// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! JSON read the way every reader of it agrees on.
//!
//! A control judges the value this gateway parses; an upstream acts on the
//! value its own parser reads from the same bytes. Two readings part where
//! JSON leaves the reader a choice:
//!
//! * a key written twice (`{"name":"a","name":"b"}`): `serde_json` keeps the
//!   last, a first-wins parser the first;
//! * two keys that differ only in letter case (`{"name":"a","Name":"b"}`):
//!   a case-insensitive reader takes them for one member. Go's
//!   `encoding/json` matches a struct field case-insensitively under Unicode
//!   simple case folding (so `ſ` is `s` and the Kelvin sign `K` is `k`) and
//!   lets the last match win; `System.Text.Json` with web defaults matches
//!   ignoring case too.
//!
//! [`parse`] refuses both: no two keys of one object are equal under
//! [`fold_key`], at any depth. [`StrictJson`] is the request extractor that
//! applies it before a body is deserialised.
//!
//! [`parse_exact`] refuses only the first: a key written twice, exactly. It
//! reads a document another reader has already admitted comparing keys
//! exactly (the control plane's parser), so that the two agree on what is
//! one document.

use std::collections::HashSet;
use std::fmt;

use axum::extract::{FromRequest, Request};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::de::{DeserializeOwned, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use crate::services::json_body;

/// A key as a case-insensitive reader compares it: every character mapped
/// to lower case, then upper case, then lower case, so that every member of
/// a Unicode simple case-folding orbit (`k`, `K`, the Kelvin sign; `s`, `S`,
/// `ſ`; `ß`, `ẞ`; `σ`, `ς`, `Σ`; a titlecase digraph and its cases) maps to
/// one string. The full mappings make it a little wider than simple folding
/// (`ß` is `ss` here): a refusal on that side is a refusal of a body no
/// client needs, never a pass of one a reader would take differently.
pub fn fold_key(key: &str) -> String {
    key.chars()
        .flat_map(char::to_lowercase)
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .collect()
}

/// Why [`parse`] refused a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// An object holds two keys equal under [`fold_key`] (an exact repeat
    /// included).
    DuplicateKey,
    /// Not one JSON value.
    Syntax,
}

/// The message the visitor fails with for a repeated key.
const DUPLICATE: &str = "brutor: duplicate key";

/// Parse one JSON value, refusing an object with two keys a reader could
/// take for one ([`fold_key`]), at any depth.
pub fn parse(bytes: &[u8]) -> Result<Value, Refused> {
    parse_with(bytes, Unique { fold: true })
}

/// Parse one JSON value, refusing an object that writes one key twice
/// exactly, at any depth. Keys that differ only in letter case are two
/// keys.
pub fn parse_exact(bytes: &[u8]) -> Result<Value, Refused> {
    parse_with(bytes, Unique { fold: false })
}

fn parse_with(bytes: &[u8], unique: Unique) -> Result<Value, Refused> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let value = unique.deserialize(&mut de).map_err(|e| {
        if e.to_string().starts_with(DUPLICATE) {
            Refused::DuplicateKey
        } else {
            Refused::Syntax
        }
    })?;
    de.end().map_err(|_| Refused::Syntax)?;
    Ok(value)
}

/// Builds a `serde_json::Value`, as `Value`'s own `Deserialize` does, and
/// fails on a repeated key instead of keeping the last. `fold`: keys are
/// compared under [`fold_key`], else exactly.
#[derive(Clone, Copy)]
struct Unique {
    fold: bool,
}

impl<'de> DeserializeSeed<'de> for Unique {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Unique {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(Number::from_f64(v).map_or(Value::Null, Value::Number))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(1024));
        while let Some(item) = seq.next_element_seed(self)? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut seen: HashSet<String> = HashSet::new();
        let mut object = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            let compared = if self.fold {
                fold_key(&key)
            } else {
                key.clone()
            };
            if !seen.insert(compared) {
                return Err(serde::de::Error::custom(DUPLICATE));
            }
            object.insert(key, map.next_value_seed(self)?);
        }
        Ok(Value::Object(object))
    }
}

/// A JSON request body read by [`parse`], then deserialised: `axum::Json`
/// with the refusal of keys a reader could take for one. The rejections are
/// `axum::Json`'s: 415 without a JSON content type, 400 for a body that is
/// not one JSON value (or repeats a key), 422 for one of the wrong shape,
/// whose text never repeats a value the body sent (`json_body`).
pub struct StrictJson<T>(pub T);

impl<T, S> FromRequest<S> for StrictJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Response> {
        if !json_body::json_content_type(&req) {
            return Err(json_body::missing_json_content_type());
        }
        let bytes = axum::body::Bytes::from_request(req, state)
            .await
            .map_err(IntoResponse::into_response)?;
        let value = parse(&bytes).map_err(|refused| {
            let message = match refused {
                Refused::DuplicateKey => {
                    "Failed to parse the request body as JSON: an object names a key twice, or two \
                     keys that differ only in letter case"
                }
                Refused::Syntax => "Failed to parse the request body as JSON",
            };
            (StatusCode::BAD_REQUEST, message).into_response()
        })?;
        // The 422 names where the body went wrong, never a value it sent.
        json_body::from_value(&value)
            .map(StrictJson)
            .map_err(|message| json_body::unprocessable(&message))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::header;
    use serde::Deserialize;
    use serde_json::json;

    #[test]
    fn folding_maps_each_case_orbit_to_one_key() {
        for orbit in [
            &["k", "K", "\u{212A}"][..],
            &["s", "S", "\u{17F}"],
            &["\u{E5}", "\u{C5}", "\u{212B}"],
            &["\u{3C9}", "\u{3A9}", "\u{2126}"],
            &["\u{3C3}", "\u{3A3}", "\u{3C2}"],
            &["\u{3B8}", "\u{398}", "\u{3D1}", "\u{3F4}"],
            &["\u{DF}", "\u{1E9E}"],
            &["\u{1C4}", "\u{1C5}", "\u{1C6}"],
            &["\u{B5}", "\u{3BC}", "\u{39C}"],
            &["\u{3B9}", "\u{399}", "\u{345}", "\u{1FBE}"],
            &["\u{1E61}", "\u{1E60}", "\u{1E9B}"],
            &["\u{10428}", "\u{10400}"],
            &["\u{13A0}", "\u{AB70}"],
        ] {
            let folded = fold_key(orbit[0]);
            for member in orbit {
                assert_eq!(fold_key(member), folded, "{orbit:?}");
            }
        }
        assert_ne!(fold_key("id"), fold_key("ids"));
        assert_ne!(fold_key("a"), fold_key("b"));
    }

    #[test]
    fn parse_refuses_keys_a_reader_takes_for_one() {
        for body in [
            r#"{"a":1,"a":2}"#,
            r#"{"a":1,"A":2}"#,
            r#"{"x":[{"to":"a","To":"b"}]}"#,
            "{\"kind\":1,\"\u{212A}ind\":2}",
            "{\"scope\":1,\"\u{17F}cope\":2}",
        ] {
            assert_eq!(parse(body.as_bytes()), Err(Refused::DuplicateKey), "{body}");
        }
        assert_eq!(parse(b"{} x"), Err(Refused::Syntax));
        assert_eq!(
            parse(br#"{"a":{"x":1},"b":{"X":2}}"#),
            Ok(json!({"a": {"x": 1}, "b": {"X": 2}}))
        );
    }

    #[test]
    fn parse_exact_refuses_a_key_written_twice_and_keeps_case_variants() {
        for body in [
            r#"{"a":1,"a":2}"#,
            r#"{"x":{"y":{"a":1,"a":1}}}"#,
            r#"{"x":[{"to":"a","to":"b"}]}"#,
        ] {
            assert_eq!(
                parse_exact(body.as_bytes()),
                Err(Refused::DuplicateKey),
                "{body}"
            );
        }
        for (body, value) in [
            (r#"{"a":1,"A":2}"#, json!({"a": 1, "A": 2})),
            (
                "{\"kind\":1,\"\u{212A}ind\":2}",
                json!({"kind": 1, "\u{212A}ind": 2}),
            ),
        ] {
            assert_eq!(parse_exact(body.as_bytes()), Ok(value), "{body}");
        }
        assert_eq!(parse_exact(b"{} x"), Err(Refused::Syntax));
        assert_eq!(parse_exact(br#"{"n":1e400}"#), Err(Refused::Syntax));
    }

    #[derive(Deserialize, Debug)]
    struct Body2 {
        message: Value,
    }

    async fn extract(content_type: Option<&str>, body: &str) -> Result<Body2, StatusCode> {
        let mut req = Request::builder().method("POST").uri("/");
        if let Some(ct) = content_type {
            req = req.header(header::CONTENT_TYPE, ct);
        }
        let req = req.body(Body::from(body.to_owned())).unwrap();
        StrictJson::<Body2>::from_request(req, &())
            .await
            .map(|StrictJson(b)| b)
            .map_err(|r| r.status())
    }

    #[tokio::test]
    async fn the_extractor_refuses_what_axum_json_refuses_and_case_variants() {
        let ok = extract(Some("application/json"), r#"{"message":{"parts":[]}}"#)
            .await
            .unwrap();
        assert_eq!(ok.message, json!({"parts": []}));
        assert!(
            extract(
                Some("application/a2a+json; charset=utf-8"),
                r#"{"message":1}"#
            )
            .await
            .is_ok()
        );
        assert_eq!(
            extract(None, r#"{"message":1}"#).await.unwrap_err(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
        assert_eq!(
            extract(Some("text/plain"), r#"{"message":1}"#)
                .await
                .unwrap_err(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
        for body in [
            r#"{"message":{"parts":[{"text":"hi"}],"Parts":[{"text":"secret"}]}}"#,
            r#"{"message":1,"Message":2}"#,
            r#"{"message":1,"message":2}"#,
            r#"{"message":1} trailing"#,
        ] {
            assert_eq!(
                extract(Some("application/json"), body).await.unwrap_err(),
                StatusCode::BAD_REQUEST,
                "{body}"
            );
        }
        assert_eq!(
            extract(Some("application/json"), r#"{"other":1}"#)
                .await
                .unwrap_err(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }

    #[derive(Deserialize, Debug)]
    struct Credentials {
        // Read only by the deserialiser: what matters is how it refuses.
        #[serde(rename = "user")]
        _user: String,
        #[serde(rename = "pin")]
        _pin: u32,
        #[serde(rename = "kind")]
        _kind: Kind,
    }

    #[derive(Deserialize, Debug)]
    #[serde(rename_all = "snake_case")]
    enum Kind {
        Password,
    }

    /// The text of a 422 for `body`.
    async fn refusal(body: &str) -> String {
        let req = Request::builder()
            .method("POST")
            .uri("/")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_owned()))
            .unwrap();
        let Err(r) = StrictJson::<Credentials>::from_request(req, &()).await else {
            panic!("{body} was taken");
        };
        assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        let bytes = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    /// A value of the wrong type or outside its set is refused by where it
    /// is, never repeated: it may be a secret sent in the wrong member.
    #[tokio::test]
    async fn a_422_never_repeats_a_submitted_value() {
        for (body, secret, path) in [
            (
                r#"{"user":"hunter2-the-secret","pin":"1","kind":"password"}"#,
                "hunter2-the-secret",
                "pin",
            ),
            (
                r#"{"user":"u","pin":"hunter2-the-secret","kind":"password"}"#,
                "hunter2-the-secret",
                "pin",
            ),
            (
                r#"{"user":"u","pin":918273645123,"kind":"password"}"#,
                "918273645123",
                "pin",
            ),
            (
                r#"{"user":"u","pin":1,"kind":"hunter2-the-secret"}"#,
                "hunter2-the-secret",
                "kind",
            ),
            (
                r#"{"user":"u","pin":1.25e3,"kind":"password"}"#,
                "1250",
                "pin",
            ),
        ] {
            let text = refusal(body).await;
            assert!(!text.contains(secret), "{body} -> {text}");
            assert!(text.contains("[redacted]"), "{body} -> {text}");
            assert!(
                text.contains(path),
                "the refusal names where: {body} -> {text}"
            );
        }
    }
}
