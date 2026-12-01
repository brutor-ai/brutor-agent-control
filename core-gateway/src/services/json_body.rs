// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A JSON request body whose refusal never repeats what the body sent.
//!
//! serde's message for a value it refuses quotes the value:
//! `invalid type: string "hunter2", expected u32`, `unknown variant
//! `hunter2``, `invalid value: integer `918273645`, ...`, and a type's own
//! `Deserialize` may put it in a message of its own. `axum::Json` answers
//! that message as its 422, so a secret sent in the wrong member (a numeric
//! password, a recovery code where a token goes) came back in the answer,
//! and into every log and trace that keeps answers.
//!
//! [`JsonBody`] is `axum::Json` for a request body with that one difference:
//! the same content-type rule (415), the same parser and the same 400 for a
//! body that is not one JSON value (serde_json's syntax messages name a line
//! and column, never text of the body), the same 422 text
//! (`Failed to deserialize the JSON body into the target type: <path>:
//! <message>`), with every value the body submitted cut out of `<message>`
//! ([`cut`]). The path (member names and indices) stays: it says where, as
//! the control plane's `loc` does. One exception: a value that exactly
//! equals a variant of the serde enum it was sent in, and of the failing
//! field, is a word of the schema and stays ([`vocabulary`](super::vocabulary)).
//! [`StrictJson`](super::strict_json) and
//! the routes that deserialise a body they already hold ([`from_value`])
//! answer through the same [`cut`].
//!
//! `tests/request_body_value_guard.rs` refuses a typed body read by
//! `axum::Json`.

use axum::extract::{FromRequest, OptionalFromRequest, Request};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::de::DeserializeOwned;
use serde_json::Value;

use super::vocabulary::{Words, segments};
use std::collections::BTreeSet;

/// What a cut value is replaced with (the control plane's word).
pub const REDACTED: &str = "[redacted]";

/// The shortest submitted value also cut where it stands bare in a message
/// (a type's own message may print it without quotes). A shorter one is cut
/// only in the forms serde quotes a value in: bare, it would cut words out of
/// the message and no secret is that short.
const BARE_MIN_CHARS: usize = 4;

/// The 422's text, as `axum::Json` words it.
const DATA_PREFIX: &str = "Failed to deserialize the JSON body into the target type";

/// A JSON request body deserialised into `T`; see the module documentation.
pub struct JsonBody<T>(pub T);

/// The body's fields read through the extractor, as through `axum::Json`.
impl<T> std::ops::Deref for JsonBody<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> std::ops::DerefMut for JsonBody<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T, S> FromRequest<S> for JsonBody<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Response> {
        if !json_content_type(&req) {
            return Err(missing_json_content_type());
        }
        let bytes = axum::body::Bytes::from_request(req, state)
            .await
            .map_err(IntoResponse::into_response)?;
        from_bytes(&bytes)
            .map(JsonBody)
            .map_err(IntoResponse::into_response)
    }
}

/// `Option<JsonBody<T>>`: `None` for a request without a content type, as
/// `Option<axum::Json<T>>`; a content type that is not JSON is refused.
impl<T, S> OptionalFromRequest<S> for JsonBody<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Option<Self>, Response> {
        if req.headers().get(header::CONTENT_TYPE).is_none() {
            return Ok(None);
        }
        <Self as FromRequest<S>>::from_request(req, state)
            .await
            .map(Some)
    }
}

/// `application/json` or `application/<anything>+json`, as `axum::Json`
/// accepts.
pub(crate) fn json_content_type(req: &Request) -> bool {
    let Some(value) = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let essence = value.split(';').next().unwrap_or("").trim();
    let Some((kind, subtype)) = essence.split_once('/') else {
        return false;
    };
    kind.eq_ignore_ascii_case("application")
        && (subtype.eq_ignore_ascii_case("json")
            || subtype.len() > 5 && subtype[subtype.len() - 5..].eq_ignore_ascii_case("+json"))
}

/// `axum::Json`'s 415.
pub(crate) fn missing_json_content_type() -> Response {
    (
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "Expected request with `Content-Type: application/json`",
    )
        .into_response()
}

/// `bytes` deserialised as `axum::Json` does (one value, nothing after it),
/// refused with a value-free message.
pub fn from_bytes<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Refusal> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value = match serde_path_to_error::deserialize(&mut deserializer) {
        Ok(value) => value,
        Err(err) => {
            let response = match err.inner().classify() {
                serde_json::error::Category::Data => {
                    // The values the body sent, to cut. A body that refused
                    // before its end may not parse as a whole: then the
                    // message is not shown at all.
                    let sent = serde_json::from_slice::<Value>(bytes).ok();
                    Refusal::unprocessable(&describe::<T>(&err, sent.as_ref()))
                }
                _ => Refusal::syntax(&err),
            };
            return Err(response);
        }
    };
    deserializer.end().map_err(|e| Refusal::syntax(&e))?;
    Ok(value)
}

/// `value` (a body already read) deserialised into `T`, or the 422's
/// value-free message (`<path>: <message>`, without the prefix).
pub fn from_value<T: DeserializeOwned>(value: &Value) -> Result<T, String> {
    serde_path_to_error::deserialize(value).map_err(|err| describe::<T>(&err, Some(value)))
}

/// A 422 with `axum::Json`'s text around `message` (from [`from_value`]).
pub fn unprocessable(message: &str) -> Response {
    Refusal::unprocessable(message).into_response()
}

/// A body refused: `axum::Json`'s status and text, the text value-free.
#[derive(Debug)]
pub struct Refusal {
    status: StatusCode,
    text: String,
}

impl Refusal {
    fn unprocessable(message: &str) -> Self {
        Self {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            text: format!("{DATA_PREFIX}: {message}"),
        }
    }

    /// `axum::Json`'s 400. serde_json's syntax and end-of-input messages are
    /// its own fixed words with a line and column; they quote nothing of the
    /// body.
    fn syntax(err: &dyn std::fmt::Display) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            text: format!("Failed to parse the request body as JSON: {err}"),
        }
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        (self.status, self.text).into_response()
    }
}

/// `<path>: <message>` with every value of `sent` cut out of the message,
/// but a word of a closed vocabulary of `T` the failing field may name; with
/// no `sent`, the message itself is withheld.
fn describe<T: DeserializeOwned>(
    err: &serde_path_to_error::Error<serde_json::Error>,
    sent: Option<&Value>,
) -> String {
    let message = match sent {
        Some(sent) => {
            let visible = Words::of_json::<T>(sent).visible_to(segments(err.path()).as_deref());
            cut_except(&err.inner().to_string(), sent, &visible)
        }
        None => REDACTED.to_owned(),
    };
    let path = err.path().to_string();
    if path == "." {
        message
    } else {
        format!("{path}: {message}")
    }
}

/// Every string and number of `sent` (not its member names), as text.
fn submitted(sent: &Value, out: &mut Vec<String>) {
    match sent {
        Value::String(s) => out.push(s.clone()),
        Value::Number(n) => out.push(n.to_string()),
        Value::Array(items) => items.iter().for_each(|v| submitted(v, out)),
        Value::Object(members) => members.values().for_each(|v| submitted(v, out)),
        Value::Null | Value::Bool(_) => {}
    }
}

/// `message` with every value of `sent` cut out: each value in the forms
/// serde quotes one in (`"<value, escaped>"` and `` `<value>` ``), and bare
/// once it is [`BARE_MIN_CHARS`] long. Overlapping cuts become one
/// [`REDACTED`]. A value that only happens to equal a word of the message
/// costs that word; no submitted value survives.
pub fn cut(message: &str, sent: &Value) -> String {
    cut_except(message, sent, &BTreeSet::new())
}

/// [`cut`], sparing the texts of `visible`: the words of a closed vocabulary
/// [`Words::visible_to`] found. A value of `sent` that is not one of them is
/// cut wherever it occurs, also where it overlaps one.
pub fn cut_except(message: &str, sent: &Value, visible: &BTreeSet<String>) -> String {
    let mut values = Vec::new();
    submitted(sent, &mut values);
    values.retain(|v| !visible.contains(v));
    let mut hidden = vec![false; message.len()];
    let mut hide = |pattern: &str| {
        if pattern.is_empty() {
            return;
        }
        for (at, m) in message.match_indices(pattern) {
            hidden[at..at + m.len()].fill(true);
        }
    };
    for v in values.iter().filter(|v| !v.is_empty()) {
        hide(&format!("{v:?}"));
        hide(&format!("`{v}`"));
        if v.chars().count() >= BARE_MIN_CHARS {
            hide(v);
        }
    }
    let mut out = String::with_capacity(message.len());
    let mut in_cut = false;
    for (at, c) in message.char_indices() {
        if hidden[at] {
            if !in_cut {
                out.push_str(REDACTED);
                in_cut = true;
            }
        } else {
            out.push(c);
            in_cut = false;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use serde::Deserialize;
    use serde_json::json;

    #[derive(Deserialize, Debug)]
    struct Login {
        username: String,
        password: String,
        #[serde(default)]
        proof: Option<Proof>,
        #[serde(default)]
        kind: Option<Kind>,
        #[serde(default)]
        tags: Vec<u8>,
    }

    #[derive(Deserialize, Debug)]
    struct Proof {
        nonce: String,
    }

    #[derive(Deserialize, Debug)]
    #[serde(rename_all = "snake_case")]
    enum Kind {
        Password,
    }

    #[derive(Deserialize, Debug)]
    #[serde(tag = "type", rename_all = "snake_case")]
    enum Tagged {
        // Read only by the deserialiser: what matters is how it refuses.
        Pin {
            #[serde(rename = "pin")]
            _pin: u32,
        },
    }

    /// Like `chrono`/`uuid` parse errors: a type's own message that prints
    /// what it refused.
    #[derive(Debug)]
    struct Quoting;
    impl<'de> Deserialize<'de> for Quoting {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            let s = String::deserialize(d)?;
            Err(serde::de::Error::custom(format!("{s} is not a date")))
        }
    }

    #[derive(Deserialize, Debug)]
    struct Dated {
        #[serde(rename = "at")]
        _at: Quoting,
    }

    fn request(content_type: Option<&str>, body: &str) -> Request {
        let mut req = Request::builder().method("POST").uri("/");
        if let Some(ct) = content_type {
            req = req.header(header::CONTENT_TYPE, ct);
        }
        req.body(Body::from(body.to_owned())).unwrap()
    }

    async fn text(r: Response) -> String {
        let bytes = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    async fn refusal<T: DeserializeOwned>(body: &str) -> (StatusCode, String) {
        let Err(r) = <JsonBody<T> as FromRequest<()>>::from_request(
            request(Some("application/json"), body),
            &(),
        )
        .await
        else {
            panic!("{body} was taken");
        };
        (r.status(), text(r).await)
    }

    #[tokio::test]
    async fn a_body_of_the_right_shape_is_taken() {
        let req = request(
            Some("application/json; charset=utf-8"),
            r#"{"username":"u","password":"p","proof":{"nonce":"n"},"kind":"password","tags":[7]}"#,
        );
        let JsonBody(login) = <JsonBody<Login> as FromRequest<()>>::from_request(req, &())
            .await
            .unwrap_or_else(|_| panic!("refused"));
        assert_eq!(login.username, "u");
        assert_eq!(login.password, "p");
        assert_eq!(login.proof.map(|p| p.nonce).as_deref(), Some("n"));
        assert!(matches!(login.kind, Some(Kind::Password)));
        assert_eq!(login.tags, [7]);
    }

    /// Every way serde quotes a value, through the request extractor: the
    /// value is cut, the path and the rest of the message stay.
    #[tokio::test]
    async fn a_422_names_where_and_never_what() {
        for (body, secret, rest) in [
            (
                r#"{"username":"u","password":918273645123}"#,
                "918273645123",
                "password: invalid type: integer [redacted], expected a string",
            ),
            (
                r#"{"username":"u","password":-91827.5}"#,
                "91827",
                "password: invalid type: floating point [redacted], expected a string",
            ),
            (
                r#"{"username":"u","password":"p","proof":"ABCD-EFGH-IJKL"}"#,
                "ABCD-EFGH-IJKL",
                "proof: invalid type: string [redacted], expected struct Proof",
            ),
            (
                r#"{"username":"u","password":"p","proof":{"nonce":73519846}}"#,
                "73519846",
                "proof.nonce: invalid type: integer [redacted]",
            ),
            (
                r#"{"username":"u","password":"p","kind":"hunter2-secret"}"#,
                "hunter2-secret",
                "kind: unknown variant [redacted], expected `password`",
            ),
            (
                r#"{"username":"u","password":"p","tags":[1,2,"x\"y-secret"]}"#,
                "y-secret",
                "tags[2]: invalid type: string [redacted], expected u8",
            ),
            (
                r#"{"username":"u","password":"p","tags":[1,300]}"#,
                "300",
                "tags[1]: invalid value: integer [redacted], expected u8",
            ),
        ] {
            let (status, text) = refusal::<Login>(body).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
            assert!(!text.contains(secret), "{body} -> {text}");
            assert!(
                text.starts_with(DATA_PREFIX) && text.contains(rest),
                "{body} -> {text}"
            );
        }
    }

    /// The paths serde reaches through a buffer (an internally tagged enum)
    /// and a type's own message are cut too.
    #[tokio::test]
    async fn a_buffered_value_and_a_types_own_message_are_cut() {
        let (_, text) = refusal::<Tagged>(r#"{"type":"pin","pin":"482915-secret"}"#).await;
        assert!(!text.contains("482915"), "{text}");
        assert!(text.contains(REDACTED), "{text}");
        let (_, text) = refusal::<Dated>(r#"{"at":"hunter2 tomorrow"}"#).await;
        assert!(!text.contains("hunter2"), "{text}");
        assert!(text.contains("at: [redacted] is not a date"), "{text}");
    }

    /// The other refusals are `axum::Json`'s; a syntax error quotes nothing
    /// of the body, and a body refused before its end withholds the message.
    #[tokio::test]
    async fn the_other_refusals_are_axum_jsons() {
        let req = request(None, "{}");
        let r = <JsonBody<Login> as FromRequest<()>>::from_request(req, &()).await;
        assert_eq!(
            r.err().unwrap().status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
        let req = request(Some("text/plain"), "{}");
        let r = <JsonBody<Login> as FromRequest<()>>::from_request(req, &()).await;
        assert_eq!(
            r.err().unwrap().status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );

        let (status, text) = refusal::<Login>(r#"{"username":"hunter2-secret" "password"}"#).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(!text.contains("hunter2"), "{text}");
        let (status, _) = refusal::<Login>(r#"{"username":"u","password":"p"} x"#).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, text) = refusal::<Login>(r#"{"username":"u","password":918273645123,"#).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(!text.contains("918273645123"), "{text}");
        assert!(text.ends_with("password: [redacted]"), "{text}");

        let (status, text) = refusal::<Login>(r#"{"username":"u"}"#).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(
            text.contains(": missing field `password` at line 1"),
            "{text}"
        );
    }

    /// `Option<JsonBody<T>>`: no content type is `None`; one that is not JSON
    /// is refused, as `Option<axum::Json<T>>`.
    #[tokio::test]
    async fn an_optional_body() {
        let none =
            <JsonBody<Login> as OptionalFromRequest<()>>::from_request(request(None, ""), &())
                .await
                .unwrap_or_else(|_| panic!("refused"));
        assert!(none.is_none());
        let refused = <JsonBody<Login> as OptionalFromRequest<()>>::from_request(
            request(Some("text/plain"), "{}"),
            &(),
        )
        .await;
        assert_eq!(
            refused.err().unwrap().status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
    }

    #[test]
    fn cut_merges_overlaps_and_spares_short_bare_words() {
        let sent = json!({"a": "secret-value", "b": "value", "c": "a", "d": 12});
        assert_eq!(
            cut("x secret-value y `a` z a \"a\" `12` 12", &sent),
            "x [redacted] y [redacted] z a [redacted] [redacted] 12"
        );
        assert_eq!(
            from_value::<u8>(&json!("hunter2-x")).unwrap_err(),
            "invalid type: string [redacted], expected u8"
        );
    }
}
