// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A request's path parameters and query string, refused without repeating
//! what the URL sent.
//!
//! axum's `Path` and `Query` answer a parameter they cannot read with a
//! message that quotes it: `Cannot parse `id` with value `hunter2` to a
//! `u32``, `unknown variant `hunter2``, and a type's own `Deserialize` may
//! put the value in a message of its own. A URL is not where a secret
//! belongs, but one pasted into the wrong place (a token as a task id, a
//! code in a filter) came back in the answer, and into every log and trace
//! that keeps answers.
//!
//! [`Path`] and [`Query`] are axum's extractors with that one difference:
//! the same parsing, the same statuses (400; 500 for a route whose
//! parameters do not fit the extractor) and the same text, with every value
//! the URL submitted cut out ([`json_body::cut`](super::json_body::cut),
//! `[redacted]`). The parameter's name stays: it says where. As in a body,
//! a value that exactly equals a variant of the enum its parameter is read
//! as, and of the failing parameter, is a word of the schema and stays
//! ([`vocabulary`](super::vocabulary)). They keep
//! axum's names so that the OpenAPI generator, which recognises a handler's
//! parameters by the extractor's name, describes them as before; a handler
//! imports them from here instead of `axum::extract`.
//!
//! `tests/request_url_value_guard.rs` refuses a path or query read by
//! axum's own extractors.

use axum::extract::rejection::PathRejection;
use axum::extract::{FromRequestParts, RawPathParams};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use serde::de::DeserializeOwned;
use serde_json::Value;

use super::json_body::{REDACTED, cut, cut_except};
use super::vocabulary::{Seg, Words, path_words, segments};

/// axum's text before a query string's refusal.
const QUERY_PREFIX: &str = "Failed to deserialize query string";

/// A request's path parameters deserialised into `T`, as `axum::extract::Path`.
#[derive(Debug)]
pub struct Path<T>(pub T);

/// A request's query string deserialised into `T`, as `axum::extract::Query`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Query<T>(pub T);

macro_rules! deref {
    ($ty:ident) => {
        /// The parameters read through the extractor, as through axum's.
        impl<T> std::ops::Deref for $ty<T> {
            type Target = T;

            fn deref(&self) -> &T {
                &self.0
            }
        }

        impl<T> std::ops::DerefMut for $ty<T> {
            fn deref_mut(&mut self) -> &mut T {
                &mut self.0
            }
        }
    };
}
deref!(Path);
deref!(Query);

/// A parameter refused: axum's status and text, the text value-free.
#[derive(Debug)]
pub struct Refusal {
    status: StatusCode,
    text: String,
}

impl Refusal {
    /// The status axum answers this refusal with.
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// The answer's text, without a submitted value.
    pub fn text(&self) -> &str {
        &self.text
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        (self.status, self.text).into_response()
    }
}

impl<T, S> FromRequestParts<S> for Query<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = Refusal;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Refusal> {
        from_query(parts.uri.query().unwrap_or_default()).map(Query)
    }
}

/// `query` (a query string without its `?`) deserialised as
/// `axum::extract::Query` does, refused with a value-free message.
pub fn from_query<T: DeserializeOwned>(query: &str) -> Result<T, Refusal> {
    let deserializer =
        serde_urlencoded::Deserializer::new(url::form_urlencoded::parse(query.as_bytes()));
    serde_path_to_error::deserialize(deserializer).map_err(|err| {
        // Every value the query string sent, percent-decoded as the
        // deserialiser saw it. The names stay: they are where, not what.
        let pairs: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        let sent = Value::Array(
            pairs
                .iter()
                .map(|(_, v)| Value::String(v.clone()))
                .collect(),
        );
        let words = Words::of_query::<T>(&pairs);
        let visible = words.visible_to(segments(err.path()).as_deref());
        let message = cut_except(&err.inner().to_string(), &sent, &visible);
        let path = err.path().to_string();
        let text = if path == "." {
            format!("{QUERY_PREFIX}: {message}")
        } else {
            format!("{QUERY_PREFIX}: {path}: {message}")
        };
        Refusal {
            status: StatusCode::BAD_REQUEST,
            text,
        }
    })
}

impl<T, S> FromRequestParts<S> for Path<T>
where
    T: DeserializeOwned + Send,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Response> {
        match axum::extract::Path::<T>::from_request_parts(parts, state).await {
            Ok(axum::extract::Path(value)) => Ok(Path(value)),
            Err(PathRejection::FailedToDeserializePathParams(err)) => {
                // The values the path sent, percent-decoded. A path that is
                // not UTF-8 has none to give (its refusal names the key only).
                let pairs: Option<Vec<(String, String)>> =
                    RawPathParams::from_request_parts(parts, state)
                        .await
                        .ok()
                        .map(|raw| {
                            raw.iter()
                                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                                .collect()
                        });
                let sent = pairs.as_ref().map(|pairs| {
                    Value::Array(
                        pairs
                            .iter()
                            .map(|(_, v)| Value::String(v.clone()))
                            .collect(),
                    )
                });
                let words = pairs.as_deref().map(path_words::<T>).unwrap_or_default();
                Err(Refusal {
                    status: err.status(),
                    text: path_text(err.kind(), &err.body_text(), sent.as_ref(), &words),
                }
                .into_response())
            }
            // MissingPathParams and anything axum adds: fixed texts.
            Err(other) => Err(other.into_response()),
        }
    }
}

/// axum's text for a path refused (`body_text`), with the value replaced:
/// each quoting form rebuilt with [`REDACTED`] where the value stood, a
/// message cut by `sent` (withheld when nothing was sent to cut by), sparing
/// the words of a closed vocabulary `words` finds for the failing parameter.
fn path_text(
    kind: &axum::extract::path::ErrorKind,
    body_text: &str,
    sent: Option<&Value>,
    words: &Words,
) -> String {
    use axum::extract::path::ErrorKind;
    let message = |m: &str, at: &[Seg]| match sent {
        Some(sent) => cut_except(m, sent, &words.visible_to(Some(at))),
        None => REDACTED.to_owned(),
    };
    match kind {
        ErrorKind::ParseErrorAtKey {
            key, expected_type, ..
        } => format!(
            "Invalid URL: Cannot parse `{key}` with value {REDACTED} to a `{expected_type}`"
        ),
        ErrorKind::ParseErrorAtIndex {
            index,
            expected_type,
            ..
        } => format!(
            "Invalid URL: Cannot parse value at index {index} with value {REDACTED} to a `{expected_type}`"
        ),
        ErrorKind::ParseError { expected_type, .. } => {
            format!("Invalid URL: Cannot parse {REDACTED} to a `{expected_type}`")
        }
        ErrorKind::DeserializeError {
            key,
            value,
            message: m,
        } => {
            let at = [Seg::Key(key.clone())];
            let shown = if sent.is_some() && words.is_visible_member(&at, value) {
                format!("`{value}`")
            } else {
                REDACTED.to_owned()
            };
            format!(
                "Invalid URL: Cannot parse `{key}` with value {shown}: {}",
                message(m, &at)
            )
        }
        // A refusal of the path as a whole: every parameter is under it.
        ErrorKind::Message(m) => format!("Invalid URL: {}", message(m, &[])),
        // The arity, an unsupported type, a key that is not UTF-8: no value
        // in them. Anything axum adds is cut all the same.
        _ => match sent {
            Some(sent) => cut(body_text, sent),
            None => body_text.to_owned(),
        },
    }
}

#[cfg(test)]
#[path = "url_params_tests.rs"]
mod tests;
