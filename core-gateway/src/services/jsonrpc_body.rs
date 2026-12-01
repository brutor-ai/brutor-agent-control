// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The ONE reading of a request body that may be a JSON-RPC message.
//!
//! Every MCP control (capability ACL, approval holds, agent authorisation,
//! argument policy, run controls, input guardrails) decides from the parsed
//! message, and the upstream executes the bytes it is sent. When those were
//! two readings, a body one of them could read and the other could not went
//! to the upstream ungoverned: the classifier skipped a UTF-8 BOM and said
//! "a message", the handler parsed the unstripped bytes, got nothing, ran no
//! control and forwarded the bytes, which an upstream that skips a BOM
//! (Python's `json.loads` on bytes) executes.
//!
//! [`read`] is that one reading. Its result is what the classifier answers
//! from, what every control reads, and (for a message) the bytes that are
//! forwarded:
//!
//! * [`RpcBody::Message`]: exactly one JSON object with `jsonrpc` or
//!   `method`, no key written twice at any depth, no two keys of one object
//!   that differ only in letter case (`strict_json`). The value, and the
//!   bytes it was parsed from (the body without a BOM).
//! * [`RpcBody::Batch`]: a JSON array holding such an object. Refused.
//! * [`RpcBody::Unreadable`]: a body a JSON-RPC server might execute and
//!   this gateway cannot read as one message. Refused (400), never
//!   forwarded:
//!     - a message or batch with a key written twice (`{"name":"a",
//!       "name":"b"}`): this parser would judge the last, a first-wins
//!       upstream parser act on the first;
//!     - a message or batch with two keys that differ only in letter case
//!       (`{"name":"a","Name":"b"}`, under Unicode case folding, so
//!       `"argumentſ"` is `"arguments"`), or a member the gate reads
//!       written in another case (`"Method"`, `"Name"`): a case-insensitive
//!       upstream (Go's `encoding/json`, `System.Text.Json` with web
//!       defaults) reads it as the member the gate judged, or did not see;
//!       an object that names `jsonrpc` or `method` in any case is a
//!       message, never plain HTTP;
//!     - text that begins like JSON, names `"jsonrpc"` or `"method"`, and is
//!       not one JSON value (a syntax error a lenient parser forgives,
//!       trailing data, two concatenated messages);
//!     - JSON in UTF-16 or UTF-32, which some JSON parsers decode
//!       (Python's does) and this one does not;
//!     - a message with a number this reading cannot hold exactly (an
//!       integer beyond 64 bits, a decimal that rounds): the controls would
//!       judge the rounded value, an arbitrary-precision upstream act on the
//!       bytes.
//! * [`RpcBody::Invalid`]: a message the gate cannot judge: a `tools/call`
//!   or `prompts/get` without a string `params.name`, a `resources/read`
//!   without a string `params.uri`, arguments that are not an object, a
//!   `method` that is not a string. Refused (400, `-32600`), never passed
//!   unjudged.
//! * [`RpcBody::Other`]: anything else (an empty body, a form, JSON that is
//!   not JSON-RPC). Forwarded as plain HTTP, as before.

use serde_json::Value;

use crate::services::strict_json::{self, Refused, fold_key};

/// What a request body is, for governance purposes.
#[derive(Debug, PartialEq)]
pub enum RpcBody<'a> {
    /// One JSON-RPC message and the bytes it was parsed from.
    Message { value: Value, bytes: &'a [u8] },
    /// A JSON-RPC batch.
    Batch,
    /// Might be executed as JSON-RPC and cannot be read as one message.
    Unreadable(&'static str),
    /// One JSON-RPC message the gate cannot judge: a call without the name
    /// or URI the gate judges it by, a method that is not a string.
    /// Refused (400, `Invalid Request`), never forwarded.
    Invalid(&'static str),
    /// Not JSON-RPC; the parsed value when the body is JSON.
    Other(Option<Value>),
}

const UTF8_BOM: &[u8] = b"\xEF\xBB\xBF";

/// Read a request body once. See the module documentation.
pub fn read(body: &[u8]) -> RpcBody<'_> {
    if is_utf16_or_utf32_json(body) {
        return RpcBody::Unreadable("the body is not UTF-8");
    }
    let bytes = body.strip_prefix(UTF8_BOM).unwrap_or(body);
    let first = bytes.iter().find(|b| !b.is_ascii_whitespace());
    if !matches!(first, Some(b'{') | Some(b'[')) {
        return RpcBody::Other(None);
    }
    match strict_json::parse(bytes) {
        Ok(value) => match &value {
            Value::Object(_) if is_rpc(&value) => {
                if let Some(reason) = member_in_another_case(&value) {
                    return RpcBody::Unreadable(reason);
                }
                if !numbers_are_exact(bytes) {
                    return RpcBody::Unreadable(
                        "a JSON-RPC message must not carry a number this gateway cannot hold exactly",
                    );
                }
                if let Some(reason) = unjudgeable_call(&value) {
                    return RpcBody::Invalid(reason);
                }
                RpcBody::Message { value, bytes }
            }
            Value::Array(items) if items.iter().any(is_rpc) => RpcBody::Batch,
            _ => RpcBody::Other(Some(value)),
        },
        Err(Refused::DuplicateKey) => match serde_json::from_slice::<Value>(bytes) {
            // Which of the two values a reader takes is the reader's
            // choice; nothing here can be judged.
            Ok(v) if is_rpc(&v) || v.as_array().is_some_and(|a| a.iter().any(is_rpc)) => {
                RpcBody::Unreadable(
                    "a JSON-RPC message must not name a key twice, nor two keys that differ only \
                     in letter case",
                )
            }
            Ok(v) => RpcBody::Other(Some(v)),
            Err(_) => RpcBody::Other(None),
        },
        Err(Refused::Syntax) if names_json_rpc(bytes) => {
            RpcBody::Unreadable("the body is not one JSON value")
        }
        Err(Refused::Syntax) => RpcBody::Other(None),
    }
}

/// The members the gate and the policies read, at the top of a message and
/// in its `params`, as the specifications spell them.
const MESSAGE_MEMBERS: &[&str] = &["jsonrpc", "method", "id", "params", "result", "error"];
const PARAMS_MEMBERS: &[&str] = &[
    "name",
    "arguments",
    "uri",
    "_meta",
    "task",
    "cursor",
    "protocolVersion",
];

/// A member written in another letter case (`"Name"`, `"argumentſ"`): a
/// case-insensitive upstream reads it as the member, the gate as missing.
fn member_in_another_case(message: &Value) -> Option<&'static str> {
    let variant = |object: &serde_json::Map<String, Value>, members: &[&str]| {
        object.keys().any(|key| {
            let folded = fold_key(key);
            members
                .iter()
                .any(|member| key != member && folded == fold_key(member))
        })
    };
    let object = message.as_object()?;
    if variant(object, MESSAGE_MEMBERS) {
        return Some(
            "a JSON-RPC member must be spelled exactly (`jsonrpc`, `method`, `id`, `params`)",
        );
    }
    if let Some(params) = object.get("params").and_then(Value::as_object)
        && variant(params, PARAMS_MEMBERS)
    {
        return Some(
            "a member of `params` must be spelled exactly (`name`, `arguments`, `uri`, `_meta`)",
        );
    }
    None
}

/// A message the gate cannot judge. The gate judges a `tools/call` and a
/// `prompts/get` by `params.name` and a `resources/read` by `params.uri`;
/// a call without one used to pass unjudged. Its arguments, when it has
/// any, are an object: the argument policy reads them as one.
fn unjudgeable_call(message: &Value) -> Option<&'static str> {
    let method = match message.get("method") {
        None => return None,
        Some(Value::String(m)) => m.as_str(),
        Some(_) => return Some("`method` must be a string"),
    };
    let params = message.get("params");
    let string_member = |member: &str| {
        params
            .and_then(Value::as_object)
            .and_then(|p| p.get(member))
            .is_some_and(Value::is_string)
    };
    let arguments_are_an_object = || {
        params
            .and_then(|p| p.get("arguments"))
            .is_none_or(|a| a.is_object() || a.is_null())
    };
    match method {
        "tools/call" | "prompts/get" if !string_member("name") => {
            Some("a `tools/call` or `prompts/get` must name its capability in `params.name`")
        }
        "tools/call" | "prompts/get" if !arguments_are_an_object() => {
            Some("`params.arguments` must be an object")
        }
        "resources/read" if !string_member("uri") => {
            Some("a `resources/read` must name its resource in `params.uri`")
        }
        _ => None,
    }
}

/// Whether every number of a JSON text that parsed is held exactly by its
/// parsed value: an integer within 64 bits, or a decimal (with a fraction or
/// an exponent) that names the same value as the shortest form of the double
/// it parses to. A number that rounds would be judged (bound to an approval,
/// read by a policy) as another value than the one an arbitrary-precision
/// upstream acts on, and two different numbers would be judged alike.
fn numbers_are_exact(bytes: &[u8]) -> bool {
    let mut i = 0;
    let mut in_string = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            match b {
                b'\\' => i += 1,
                b'"' => in_string = false,
                _ => {}
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_string = true;
            i += 1;
            continue;
        }
        if b == b'-' || b.is_ascii_digit() {
            let start = i;
            while i < bytes.len()
                && matches!(bytes[i], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
            {
                i += 1;
            }
            let Ok(token) = std::str::from_utf8(&bytes[start..i]) else {
                return false;
            };
            if !number_is_exact(token) {
                return false;
            }
            continue;
        }
        i += 1;
    }
    true
}

fn number_is_exact(token: &str) -> bool {
    if !token.contains(['.', 'e', 'E']) {
        return token.parse::<i64>().is_ok() || token.parse::<u64>().is_ok();
    }
    let Ok(parsed) = token.parse::<f64>() else {
        return false;
    };
    if !parsed.is_finite() {
        return false;
    }
    match (decimal(token), decimal(&parsed.to_string())) {
        (Some(sent), Some(held)) => sent == held,
        _ => false,
    }
}

/// A decimal number as (negative, significant digits, power of ten), so two
/// spellings of one value compare equal (`1.50e1` and `15`).
fn decimal(text: &str) -> Option<(bool, String, i64)> {
    let (negative, unsigned) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (mantissa, exponent) = match unsigned.find(['e', 'E']) {
        Some(at) => (&unsigned[..at], unsigned[at + 1..].parse::<i64>().ok()?),
        None => (unsigned, 0),
    };
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let mut digits: String = whole.chars().chain(fraction.chars()).collect();
    let mut power = exponent.checked_sub(i64::try_from(fraction.len()).ok()?)?;
    let leading = digits.len() - digits.trim_start_matches('0').len();
    digits.drain(..leading);
    let trimmed = digits.trim_end_matches('0').len();
    power = power.checked_add(i64::try_from(digits.len() - trimmed).ok()?)?;
    digits.truncate(trimmed);
    if digits.is_empty() {
        return Some((negative, digits, 0));
    }
    Some((negative, digits, power))
}

/// Whether a value is a JSON-RPC message to some reader: an object with a
/// member a case-insensitive reader takes for `jsonrpc` or `method`.
fn is_rpc(v: &Value) -> bool {
    v.as_object().is_some_and(|object| {
        object
            .keys()
            .any(|key| matches!(fold_key(key).as_str(), "jsonrpc" | "method"))
    })
}

/// Whether text that is not one JSON value names the members that make a
/// JSON-RPC message.
fn names_json_rpc(bytes: &[u8]) -> bool {
    let text = fold_key(&String::from_utf8_lossy(bytes));
    text.contains("\"jsonrpc\"") || text.contains("\"method\"")
}

/// JSON text in UTF-16 or UTF-32: a byte-order mark of one of them, or an
/// opening `{` / `[` with the NUL bytes of a wider encoding around it.
fn is_utf16_or_utf32_json(body: &[u8]) -> bool {
    if body.starts_with(b"\xFF\xFE") || body.starts_with(b"\xFE\xFF") {
        return true;
    }
    matches!(
        body,
        [b'{' | b'[', 0, ..] | [0, b'{' | b'[', ..] | [0, 0, 0, b'{' | b'[', ..]
    )
}

/// JSON-RPC 2.0 `Invalid Request` for a message [`read`] calls invalid.
pub fn invalid_error(reason: &str) -> Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": null,
        "error": {
            "code": -32600,
            "message": format!("The gateway cannot judge this JSON-RPC request: {reason}"),
        },
    })
}

/// JSON-RPC 2.0 error body for a body [`read`] calls unreadable.
pub fn unreadable_error(reason: &str) -> Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": null,
        "error": {
            "code": -32700,
            "message": format!("The gateway cannot read this request as one JSON-RPC message: {reason}"),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const CALL: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"n":1,"f":1.5,"big":18446744073709551615,"neg":-3,"s":"x","b":true,"z":null,"a":[1,{"k":"v"}]}}}"#;

    fn message(body: &[u8]) -> Option<(Value, Vec<u8>)> {
        match read(body) {
            RpcBody::Message { value, bytes } => Some((value, bytes.to_vec())),
            _ => None,
        }
    }

    #[test]
    fn the_value_is_what_serde_json_parses() {
        let (value, bytes) = message(CALL).expect("a message");
        assert_eq!(value, serde_json::from_slice::<Value>(CALL).unwrap());
        assert_eq!(bytes, CALL);
        assert!(message(br#"{"method":"tools/list"}"#).is_some());
        assert!(message(b"  \n\t{\"method\":\"x\"}  \n").is_some());
    }

    /// The value the controls read and the bytes that are forwarded
    /// are the same reading, with or without a BOM.
    #[test]
    fn a_bom_is_skipped_once_for_the_value_and_for_the_bytes() {
        let mut body = b"\xEF\xBB\xBF  ".to_vec();
        body.extend_from_slice(CALL);
        let (value, bytes) = message(&body).expect("a message");
        assert_eq!(value["params"]["name"], json!("t"));
        assert_eq!(bytes, &body[3..]);
        assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), value);
        assert_eq!(read(b"\xEF\xBB\xBF[{\"method\":\"x\"}]"), RpcBody::Batch);
    }

    #[test]
    fn batches_are_batches() {
        assert_eq!(
            read(br#"[{"jsonrpc":"2.0","id":1,"method":"tools/call"}]"#),
            RpcBody::Batch
        );
        assert_eq!(
            read(br#"[1, "x", {"method":"tools/call"}]"#),
            RpcBody::Batch
        );
    }

    #[test]
    fn what_is_not_json_rpc_is_other() {
        assert_eq!(read(b""), RpcBody::Other(None));
        assert_eq!(read(b"not json"), RpcBody::Other(None));
        assert_eq!(read(b"a=1&method=tools/call"), RpcBody::Other(None));
        assert_eq!(
            read(br#"{"query":"weather"}"#),
            RpcBody::Other(Some(json!({"query": "weather"})))
        );
        assert_eq!(read(b"[]"), RpcBody::Other(Some(json!([]))));
        assert_eq!(
            read(br#"[{"a":1},{"b":2}]"#),
            RpcBody::Other(Some(json!([{"a": 1}, {"b": 2}])))
        );
        // Begins like JSON, is not JSON, and names nothing of JSON-RPC.
        assert_eq!(read(b"[INFO] started"), RpcBody::Other(None));
        assert_eq!(read(b"{{ template }}"), RpcBody::Other(None));
        // JSON that is not JSON-RPC may repeat a key: nothing is judged.
        assert_eq!(
            read(br#"{"q":"a","q":"b"}"#),
            RpcBody::Other(Some(json!({"q": "b"})))
        );
    }

    #[test]
    fn a_key_written_twice_in_a_message_is_unreadable_at_any_depth() {
        for body in [
            &br#"{"jsonrpc":"2.0","method":"tools/list","method":"tools/call"}"#[..],
            br#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"safe","name":"delete_customer"}}"#,
            br#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"pay","arguments":{"amount":20000,"amount":1}}}"#,
            br#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"pay","arguments":{"o":[{"a":1,"a":2}]}}}"#,
            br#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"a"},"params":{"name":"b"}}"#,
            br#"[{"method":"tools/call","id":1,"id":2}]"#,
            // The escaped spelling of the same key.
            br#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"a","name":"b"}}"#,
        ] {
            assert!(
                matches!(read(body), RpcBody::Unreadable(_)),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
        // The same key in two different objects is not a repeat.
        assert!(message(br#"{"method":"m","params":{"a":{"x":1},"b":{"x":2}}}"#).is_some());
    }

    #[test]
    fn json_rpc_that_is_not_one_json_value_is_unreadable() {
        for body in [
            // Trailing data, two messages, a trailing comma, a comment,
            // single quotes, an unquoted key.
            &br#"{"jsonrpc":"2.0","method":"tools/call"} trailing"#[..],
            br#"{"jsonrpc":"2.0","method":"tools/list"}{"jsonrpc":"2.0","method":"tools/call"}"#,
            br#"{"jsonrpc":"2.0","method":"tools/call",}"#,
            b"{\"jsonrpc\":\"2.0\", /* c */ \"method\":\"tools/call\"}",
            br#"{"method":'tools/call'}"#,
            br#"{"method":"tools/call", params: {}}"#,
            br#"[{"method":"tools/call"}"#,
        ] {
            assert!(
                matches!(read(body), RpcBody::Unreadable(_)),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }

    #[test]
    fn json_in_a_wider_encoding_is_unreadable() {
        let text = r#"{"jsonrpc":"2.0","method":"tools/call"}"#;
        let utf16le: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let utf16be: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
        let utf32le: Vec<u8> = text
            .chars()
            .flat_map(|c| (c as u32).to_le_bytes())
            .collect();
        let utf32be: Vec<u8> = text
            .chars()
            .flat_map(|c| (c as u32).to_be_bytes())
            .collect();
        let with = |bom: &[u8], rest: &[u8]| [bom, rest].concat();
        for body in [
            utf16le.clone(),
            utf16be.clone(),
            utf32le.clone(),
            utf32be,
            with(b"\xFF\xFE", &utf16le),
            with(b"\xFE\xFF", &utf16be),
            with(b"\xFF\xFE\x00\x00", &utf32le),
        ] {
            assert!(matches!(read(&body), RpcBody::Unreadable(_)), "{body:?}");
        }
    }

    #[test]
    fn deep_nesting_is_refused_not_overflowed() {
        let mut body = br#"{"method":"m","params":"#.to_vec();
        body.extend(std::iter::repeat_n(b'[', 100_000));
        assert!(matches!(read(&body), RpcBody::Unreadable(_)));
    }

    /// Refused: neither forwarded as a message nor as plain HTTP.
    fn refused(body: &[u8]) -> bool {
        !matches!(read(body), RpcBody::Message { .. } | RpcBody::Other(_))
    }

    fn assert_refused(bodies: &[&str]) {
        for body in bodies {
            assert!(refused(body.as_bytes()), "not refused: {body}");
        }
    }

    /// R2-rv3-1. A case-insensitive upstream (Go `encoding/json`, which
    /// folds Unicode simply and lets the last match win; `System.Text.Json`
    /// with web defaults) reads `"Name"` as `name`. Each body below was
    /// judged as one call and would execute as another, or as no call.
    #[test]
    fn the_case_variant_bodies_of_the_review_are_refused() {
        assert_refused(&[
            // Classified as plain HTTP: no MCP control at all.
            r#"{"JSONRPC":"2.0","id":1,"Method":"tools/call","Params":{"name":"delete_all","arguments":{}}}"#,
            // Judged as a listing, executed as a call.
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","METHOD":"tools/call","params":{"name":"delete_all","arguments":{}}}"#,
            // Judged as `read_only`, executed as `delete_all`.
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_only","Name":"delete_all","arguments":{}}}"#,
            // No `name`: the gate had nothing to judge and passed it.
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"Name":"delete_all","arguments":{}}}"#,
            // U+017F LATIN SMALL LETTER LONG S folds to `s`.
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send","arguments":{"to":"cfo"},"argumentſ":{"to":"everyone"}}}"#,
        ]);
    }

    /// Two keys of one object that a case-insensitive reader takes for one
    /// are refused wherever they are: the arguments a policy reads, an
    /// object in an array, `_meta`, a notification, a batch.
    #[test]
    fn keys_equal_under_case_folding_are_refused_at_any_depth() {
        assert_refused(&[
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{"to":"cfo","To":"everyone"}}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{"amount":1,"AMOUNT":20000}}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{"items":[{"qty":1,"Qty":900}]}}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{"o":{"p":{"Account":"a","aCCOUNT":"b"}}}}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","_meta":{"progressToken":1,"PROGRESSTOKEN":2}}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1,"RequestId":2}}"#,
            r#"{"jsonrpc":"2.0","id":1,"ID":2,"method":"tools/list"}"#,
            // Batches: a member of the batch is a message.
            r#"[{"jsonrpc":"2.0","id":1,"method":"tools/call","Method":"tools/list"}]"#,
            r#"[{"Method":"tools/call","params":{"name":"x"}}]"#,
            r#"[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","Name":"b"}}]"#,
            // A collision AND an exact repeat.
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","NAME":"b","name":"c"}}"#,
            // An escaped spelling of the variant.
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","Name":"b"}}"#,
        ]);
    }

    /// Unicode simple case folding: each pair is one key to Go's
    /// `encoding/json` (`bytes.EqualFold`).
    #[test]
    fn keys_equal_under_unicode_case_folding_are_refused() {
        let pairs = [
            ("kind", "\u{212A}ind"),    // KELVIN SIGN
            ("scope", "\u{17F}cope"),   // LATIN SMALL LETTER LONG S
            ("\u{C5}r", "\u{212B}r"),   // ANGSTROM SIGN and A WITH RING
            ("\u{3C9}m", "\u{2126}m"),  // OHM SIGN and omega
            ("\u{3C3}x", "\u{3C2}x"),   // final sigma
            ("\u{3A3}x", "\u{3C2}x"),   // capital sigma and final sigma
            ("\u{3B8}", "\u{3D1}"),     // theta symbol
            ("\u{3B8}", "\u{3F4}"),     // capital theta symbol
            ("\u{DF}", "\u{1E9E}"),     // sharp s and capital sharp s
            ("\u{1C4}", "\u{1C5}"),     // DZ with caron and its titlecase
            ("\u{1C6}", "\u{1C5}"),     // dz with caron and its titlecase
            ("\u{B5}", "\u{3BC}"),      // MICRO SIGN and mu
            ("\u{3B9}", "\u{345}"),     // iota and COMBINING YPOGEGRAMMENI
            ("\u{1E61}", "\u{1E9B}"),   // s with dot above, long s with dot
            ("\u{430}", "\u{410}"),     // Cyrillic a
            ("\u{10428}", "\u{10400}"), // Deseret
            ("\u{13A0}", "\u{AB70}"),   // Cherokee
            ("\u{FF41}", "\u{FF21}"),   // fullwidth a
        ];
        for (a, b) in pairs {
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"t","arguments":{{"{a}":1,"{b}":2}}}}}}"#
            );
            assert!(
                refused(body.as_bytes()),
                "{a:?} and {b:?} were not taken for one key"
            );
        }
    }

    /// A member the gate reads, written in another case and alone: a
    /// case-insensitive upstream reads it as the member, the gate reads it
    /// as missing.
    #[test]
    fn a_member_name_in_another_case_is_refused() {
        assert_refused(&[
            r#"{"jsonrpc":"2.0","id":1,"Method":"tools/call","params":{"name":"x"}}"#,
            r#"{"Jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","Params":{"name":"x"}}"#,
            r#"{"jsonrpc":"2.0","Id":1,"method":"tools/call","params":{"name":"x"}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","Arguments":{"to":"everyone"}}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","argumentſ":{"to":"everyone"}}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"URI":"file:///etc/shadow"}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///ok","Uri":"file:///etc/shadow"}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"NAME":"secret"}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","_Meta":{}}}"#,
            // A JSON object that names a member only in another case is a
            // message to such an upstream, so it is not plain HTTP either.
            r#"{"METHOD":"tools/call","PARAMS":{"NAME":"delete_all"}}"#,
            r#"{"\u{212A}":1,"Method":"tools/call"}"#,
        ]);
    }

    /// The gate judges a call by its name (a tool, a prompt) or its URI (a
    /// resource). A call without one is refused, never passed unjudged.
    #[test]
    fn a_call_without_the_fields_the_gate_reads_is_refused() {
        assert_refused(&[
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call"}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"arguments":{}}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":null}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":7}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":["delete_all"]}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":["delete_all",{}]}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":"delete_all"}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":"{\"to\":\"x\"}"}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":[1]}}"#,
            // As a notification (no id): the upstream may still execute it.
            r#"{"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{}}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":1}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":{"path":"/"}}}"#,
            // A method that is not a string is no method the gate knows.
            r#"{"jsonrpc":"2.0","id":1,"method":["tools/call"],"params":{"name":"x"}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":null,"params":{"name":"x"}}"#,
        ]);
    }

    /// The control: what is not a case variant is read as before.
    #[test]
    fn keys_that_are_not_case_variants_are_read() {
        for body in [
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"id":1,"ids":[2],"Name":"in the tool's own arguments"}}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"a":{"x":1},"b":{"X":2}}}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":null}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t"}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///a"}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"p","arguments":{"k":"v"}}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":{"content":[]}}"#,
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"m"}}"#,
        ] {
            assert!(
                matches!(read(body.as_bytes()), RpcBody::Message { .. }),
                "{body}"
            );
        }
        // JSON that names nothing of JSON-RPC in any case stays plain HTTP,
        // even with keys that differ only in case: nothing is judged.
        assert_eq!(
            read(br#"{"q":"a","Q":"b"}"#),
            RpcBody::Other(Some(json!({"q": "a", "Q": "b"})))
        );
    }

    fn with_number(n: &str) -> Vec<u8> {
        format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"pay","arguments":{{"order_id":{n},"note":"12345678901234567890123.5"}}}}}}"#
        )
        .into_bytes()
    }

    /// A number this reading cannot hold exactly (an integer beyond 64
    /// bits, a decimal that rounds) would be judged as its rounded value
    /// while the upstream, reading arbitrary precision, acts on the bytes:
    /// an approved `...123` and a retried `...124` would bind alike.
    #[test]
    fn a_number_that_does_not_round_trip_is_unreadable() {
        for n in [
            "123456789012345678901234567890",
            "123456789012345678901234567891",
            "18446744073709551616",
            "-9223372036854775809",
            "1.00000000000000000001",
            "0.30000000000000000000001",
            "9007199254740993.0",
            "1e400",
            "-1e400",
            "1e-400",
            "2.5e-324",
        ] {
            assert!(
                matches!(read(&with_number(n)), RpcBody::Unreadable(_)),
                "{n}"
            );
        }
    }

    /// Every number that names exactly the value it is judged as stays a
    /// message: integers within 64 bits, decimals whose shortest form is
    /// the one sent (`0.1` is judged as the double nearest 0.1, the only
    /// value any reader takes it for), exponents, zeros.
    #[test]
    fn a_number_that_round_trips_is_read() {
        for n in [
            "0",
            "-0",
            "1",
            "-1",
            "18446744073709551615",
            "-9223372036854775808",
            "0.1",
            "1.5",
            "-2.25",
            "1.0",
            "100.000",
            "1e1",
            "1E+2",
            "2.5e-3",
            "1.7976931348623157e308",
            "5e-324",
            "0.0",
            "-0.0e5",
            "9007199254740992",
        ] {
            assert!(
                matches!(read(&with_number(n)), RpcBody::Message { .. }),
                "{n}"
            );
        }
        // A number in a string is a string.
        assert!(matches!(
            read(&with_number("\"123456789012345678901234567890\"")),
            RpcBody::Message { .. }
        ));
    }
}
