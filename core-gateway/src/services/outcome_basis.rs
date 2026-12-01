// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # A delegate's outcome basis
//!
//! What an A2A delegate says its outcome rests on: the business records it
//! read (`record`, repeatable), as of when (`as_of`), under which ruleset
//! (`ruleset`) and until when (`expires`), optionally signed by the
//! delegate. The ONE place the core parses, judges and seals a basis
//! (`tests/run_outcome_guard.rs` and `tests/record_id_guard.rs` pin it):
//!
//! 1. [`parse`] — the value in the carrier the outcome id came from (the
//!    `X-Brutor-Outcome-Basis` header lines, or `brutor.outcome.basis` in the
//!    same metadata object), its grammar, the clock rules, and the
//!    delegate's detached signature (verified against the card's
//!    registered keys). Catalogue-independent.
//! 2. [`judge`] — against the catalogue outcome's [`BasisSpec`]: `none`,
//!    `ok`, `capped`, `missing` or `invalid`, and the effective expiry.
//!    Pure and key-free. [`unjudged`] for an outcome the catalogue does not
//!    declare (its parse results are kept, its conformance is NULL).
//! 3. [`seal`] — the stored objects: the sealed one (record ids and the raw
//!    text only as keyed hashes, the signature only as its verdict) and the
//!    clear one (the clear ids and raw text, outside the audit chain,
//!    erasable). [`sealed_object`] is the one builder of the sealed form.
//!
//! [`from_stored`] reads a sealed object back for the run ledger's
//! re-judgement at finalize, which needs no key ([`resealed`]).
//!
//! A malformed, oversized or unverifiable basis never fails, delays or
//! changes the status of the call: it is recorded as what it is.
//!
//! The clear record ids and the raw text live only in [`NormalForm`],
//! which serialises nothing and prints nothing; no log line, metric label
//! or error carries them.

use brutor_time::{SignedDuration, UtcDateTime};
use serde_json::{Map, Value, json};

use crate::services::record_id::{self, RecordIdKey, SealedRecordId};
use crate::services::run_outcome::{
    AS_OF_FUTURE_SKEW_SECONDS, BASIS_FIELDS, BASIS_SIGNATURE_TYP, BasisSpec, MAX_BASIS_BYTES,
    MAX_BASIS_RECORDS, MAX_BASIS_SIGNATURE_BYTES, MAX_OUTCOME_SIGNING_KEYS, MAX_RECORD_ID,
    MAX_RECORD_KIND, MAX_RECORD_VERSION, MAX_RULESET_NAME, MAX_RULESET_VERSION,
    MAX_VALIDITY_SECONDS, basis_conformance as bc, basis_signature as sig,
};

/// The problem codes of an `invalid` basis, in their order of precedence.
pub mod problem {
    pub const MULTIPLE_VALUES: &str = "multiple_values";
    pub const NOT_A_STRING: &str = "not_a_string";
    pub const TOO_LONG: &str = "too_long";
    pub const NOT_ASCII: &str = "not_ascii";
    pub const MALFORMED_ENTRY: &str = "malformed_entry";
    pub const UNKNOWN_FIELD: &str = "unknown_field";
    pub const DUPLICATE_FIELD: &str = "duplicate_field";
    pub const TOO_MANY_RECORDS: &str = "too_many_records";
    pub const BAD_RECORD: &str = "bad_record";
    pub const DUPLICATE_RECORD: &str = "duplicate_record";
    pub const BAD_TIMESTAMP: &str = "bad_timestamp";
    pub const BAD_RULESET: &str = "bad_ruleset";
    pub const AS_OF_IN_FUTURE: &str = "as_of_in_future";
    pub const EXPIRES_BEFORE_AS_OF: &str = "expires_before_as_of";
    pub const SIGNATURE_INVALID: &str = "signature_invalid";
    pub const SIGNATURE_REQUIRED: &str = "signature_required";
    pub const UNREADABLE: &str = "unreadable";
    pub const RECORD_KEY_UNAVAILABLE: &str = "record_key_unavailable";
    pub const ALL: [&str; 18] = [
        MULTIPLE_VALUES,
        NOT_A_STRING,
        TOO_LONG,
        NOT_ASCII,
        MALFORMED_ENTRY,
        UNKNOWN_FIELD,
        DUPLICATE_FIELD,
        TOO_MANY_RECORDS,
        BAD_RECORD,
        DUPLICATE_RECORD,
        BAD_TIMESTAMP,
        BAD_RULESET,
        AS_OF_IN_FUTURE,
        EXPIRES_BEFORE_AS_OF,
        SIGNATURE_INVALID,
        SIGNATURE_REQUIRED,
        UNREADABLE,
        RECORD_KEY_UNAVAILABLE,
    ];
}

/// Where the outcome id, and therefore the basis, came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carrier {
    Header,
    Metadata,
}

impl Carrier {
    pub fn as_str(self) -> &'static str {
        match self {
            Carrier::Header => "header",
            Carrier::Metadata => "metadata",
        }
    }

    fn parse(s: &str) -> Option<Carrier> {
        match s {
            "header" => Some(Carrier::Header),
            "metadata" => Some(Carrier::Metadata),
            _ => None,
        }
    }
}

/// What the reply carried in the outcome id's carrier: the basis value and
/// the signature over it. The other carrier is never read.
#[derive(Debug, Clone, PartialEq)]
pub enum ReportedBasis {
    /// The reply's `X-Brutor-Outcome-Basis` and
    /// `X-Brutor-Outcome-Basis-Signature` lines, each as received.
    Header {
        basis: Vec<Vec<u8>>,
        signature: Vec<Vec<u8>>,
    },
    /// `brutor.outcome.basis` and `brutor.outcome.basis_signature` of the
    /// metadata object that carries the outcome id; `None` = key absent.
    Metadata {
        basis: Option<Value>,
        signature: Option<Value>,
    },
}

impl ReportedBasis {
    pub fn carrier(&self) -> Carrier {
        match self {
            ReportedBasis::Header { .. } => Carrier::Header,
            ReportedBasis::Metadata { .. } => Carrier::Metadata,
        }
    }
}

// ---------------------------------------------------------------------------
// The parsed basis
// ---------------------------------------------------------------------------

/// A record the delegate named, in the clear. Lives only in [`NormalForm`].
struct ClearRecord {
    kind: String,
    id: String,
    version: String,
}

/// The clear record ids and the raw text of a received basis. In memory
/// only: it implements no `Serialize` and prints nothing of itself, so a
/// clear id cannot be written or logged by accident.
pub struct NormalForm {
    raw: String,
    records: Vec<ClearRecord>,
}

impl std::fmt::Debug for NormalForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NormalForm({} records, ..)", self.records.len())
    }
}

/// A record as stored: kind and version in clear, the id as its keyed hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedRecord {
    pub kind: String,
    pub id_hmac: SealedRecordId,
    pub version: String,
}

/// The verdict on the delegate's signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureVerdict {
    /// One of [`sig::ALL`].
    pub verdict: &'static str,
    /// The key the signature named, when the card registered it.
    pub kid: Option<String>,
}

impl SignatureVerdict {
    fn absent() -> Self {
        Self {
            verdict: sig::ABSENT,
            kid: None,
        }
    }

    fn invalid(kid: Option<&str>) -> Self {
        Self {
            verdict: sig::INVALID,
            kid: kid.map(str::to_owned),
        }
    }

    fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("verdict".into(), Value::String(self.verdict.into()));
        if let Some(k) = &self.kid {
            m.insert("kid".into(), Value::String(k.clone()));
        }
        Value::Object(m)
    }
}

#[derive(Debug)]
enum Body {
    /// No basis value was received.
    NotReceived,
    /// A basis value was received (and, when it parsed, its records).
    Received(NormalForm),
    /// Read back from a sealed object.
    Stored {
        raw_hmac: Option<String>,
        records: Vec<SealedRecord>,
        /// A basis value had been received.
        received: bool,
    },
}

/// A basis after the parse stage (grammar, clock, signature).
#[derive(Debug)]
pub struct Parsed {
    carrier: Option<Carrier>,
    received_at: Option<UtcDateTime>,
    body: Body,
    problem: Option<&'static str>,
    as_of: Option<UtcDateTime>,
    ruleset: Option<String>,
    expires: Option<UtcDateTime>,
    signature: Option<SignatureVerdict>,
}

impl Parsed {
    fn new(carrier: Option<Carrier>, received_at: Option<UtcDateTime>) -> Self {
        Self {
            carrier,
            received_at,
            body: Body::NotReceived,
            problem: None,
            as_of: None,
            ruleset: None,
            expires: None,
            signature: None,
        }
    }

    /// Whether a basis value was received.
    pub fn reported(&self) -> bool {
        match &self.body {
            Body::NotReceived => false,
            Body::Received(_) => true,
            Body::Stored { received, .. } => *received,
        }
    }

    /// The parse-stage problem, if any.
    pub fn problem(&self) -> Option<&'static str> {
        self.problem
    }

    /// The signature verdict, if a basis value or a signature was received.
    pub fn signature(&self) -> Option<&SignatureVerdict> {
        self.signature.as_ref()
    }

    fn record_count(&self) -> usize {
        match &self.body {
            Body::NotReceived => 0,
            Body::Received(n) => n.records.len(),
            Body::Stored { records, .. } => records.len(),
        }
    }

    fn drop_parsed_members(&mut self) {
        if let Body::Received(n) = &mut self.body {
            n.records.clear();
        }
        self.as_of = None;
        self.ruleset = None;
        self.expires = None;
    }
}

// ---------------------------------------------------------------------------
// Timestamps
// ---------------------------------------------------------------------------

/// The audit chain's canonical timestamp: six fractional digits, `Z`.
pub fn canonical(t: &UtcDateTime) -> String {
    t.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()
}

/// `t` truncated (never rounded) to microseconds.
pub fn truncate_to_micros(t: UtcDateTime) -> UtcDateTime {
    t - SignedDuration::from_nanos(i64::from(t.subsec_nanos() % 1_000))
}

fn digits(s: &[u8]) -> Option<u32> {
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    s.iter().try_fold(0u32, |n, d| {
        n.checked_mul(10)?.checked_add(u32::from(d - b'0'))
    })
}

/// RFC 3339 in UTC only: `YYYY-MM-DDTHH:MM:SS[.f{1,9}]Z`, a real date,
/// no leap second, year 0001–9999; fractions truncated to microseconds.
pub fn parse_timestamp(s: &str) -> Option<UtcDateTime> {
    let b = s.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let (year, month, day) = (digits(&b[0..4])?, digits(&b[5..7])?, digits(&b[8..10])?);
    let (hour, minute, second) = (
        digits(&b[11..13])?,
        digits(&b[14..16])?,
        digits(&b[17..19])?,
    );
    let rest = &b[19..];
    let micros = match rest {
        [b'Z'] => 0,
        [b'.', frac @ .., b'Z'] if (1..=9).contains(&frac.len()) => {
            digits(frac)?;
            let six: Vec<u8> = frac
                .iter()
                .copied()
                .chain(std::iter::repeat(b'0'))
                .take(6)
                .collect();
            digits(&six)?
        }
        _ => return None,
    };
    if !(1..=9999).contains(&year) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let at =
        UtcDateTime::from_ymd_hms(i32::try_from(year).ok()?, month, day, hour, minute, second)?;
    at.checked_add(SignedDuration::from_micros(i64::from(micros)))
}

fn parse_canonical(v: &Value) -> Option<UtcDateTime> {
    let s = v.as_str()?;
    let t = parse_timestamp(s)?;
    (canonical(&t) == s).then_some(t)
}

// ---------------------------------------------------------------------------
// The grammar
// ---------------------------------------------------------------------------

fn is_token(s: &str, max: usize, extra: &[u8]) -> bool {
    (1..=max).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b) || extra.contains(&b))
}

fn is_kind(s: &str) -> bool {
    is_token(s, MAX_RECORD_KIND, b"")
}

fn is_record_id(s: &str) -> bool {
    is_token(s, MAX_RECORD_ID, b":")
}

/// A record version as a basis states it.
pub(crate) fn is_version(s: &str) -> bool {
    is_token(s, MAX_RECORD_VERSION, b":+")
}

fn is_ruleset(s: &str) -> bool {
    let mut parts = s.split('@');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(name), Some(version), None) => {
            is_token(name, MAX_RULESET_NAME, b":") && is_token(version, MAX_RULESET_VERSION, b":+")
        }
        _ => false,
    }
}

fn trim(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t')
}

fn trim_bytes(b: &[u8]) -> &[u8] {
    let start = b
        .iter()
        .position(|c| *c != b' ' && *c != b'\t')
        .unwrap_or(b.len());
    let end = b
        .iter()
        .rposition(|c| *c != b' ' && *c != b'\t')
        .map_or(start, |e| e + 1);
    &b[start..end]
}

/// The entries of a value that passed the value-level rules; the first
/// problem, or `None`.
fn entries(p: &mut Parsed, n: &mut NormalForm, value: &str) -> Option<&'static str> {
    let mut seen: Vec<&str> = Vec::new();
    for entry in value.split(';') {
        let entry = trim(entry);
        if entry.is_empty() {
            continue;
        }
        let Some((key, val)) = entry.split_once('=') else {
            return Some(problem::MALFORMED_ENTRY);
        };
        let (key, val) = (trim(key), trim(val));
        if key.is_empty() || val.is_empty() {
            return Some(problem::MALFORMED_ENTRY);
        }
        let Some(field) = BASIS_FIELDS.iter().find(|f| **f == key) else {
            return Some(problem::UNKNOWN_FIELD);
        };
        if *field != "record" && seen.contains(field) {
            return Some(problem::DUPLICATE_FIELD);
        }
        seen.push(field);
        match *field {
            "record" => {
                if n.records.len() == MAX_BASIS_RECORDS {
                    return Some(problem::TOO_MANY_RECORDS);
                }
                if val.matches('@').count() != 1 {
                    return Some(problem::BAD_RECORD);
                }
                let Some((left, version)) = val.split_once('@') else {
                    return Some(problem::BAD_RECORD);
                };
                let Some((kind, id)) = left.split_once(':') else {
                    return Some(problem::BAD_RECORD);
                };
                if !(is_kind(kind) && is_record_id(id) && is_version(version)) {
                    return Some(problem::BAD_RECORD);
                }
                if n.records.iter().any(|r| r.kind == kind && r.id == id) {
                    return Some(problem::DUPLICATE_RECORD);
                }
                n.records.push(ClearRecord {
                    kind: kind.to_owned(),
                    id: id.to_owned(),
                    version: version.to_owned(),
                });
            }
            "as_of" | "expires" => {
                let Some(t) = parse_timestamp(val) else {
                    return Some(problem::BAD_TIMESTAMP);
                };
                if *field == "as_of" {
                    p.as_of = Some(t);
                } else {
                    p.expires = Some(t);
                }
            }
            _ => {
                if !is_ruleset(val) {
                    return Some(problem::BAD_RULESET);
                }
                p.ruleset = Some(val.to_owned());
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Parse
// ---------------------------------------------------------------------------

/// The received basis value: its raw text, the signing payload, and the
/// value-level problem.
struct ReceivedValue {
    raw: String,
    payload: Option<Vec<u8>>,
    text: String,
    first: Option<&'static str>,
}

fn jcs_text(v: &Value) -> String {
    crate::services::a2a_v1::jcs::canonicalize_value(v)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default()
}

fn received_value(input: &ReportedBasis) -> Option<ReceivedValue> {
    let (text, payload, first) = match input {
        ReportedBasis::Header { basis, .. } => match basis.as_slice() {
            [] => return None,
            [one] => {
                let t = trim_bytes(one);
                if t.is_empty() {
                    return None;
                }
                let text = String::from_utf8_lossy(t).into_owned();
                let first = (t.len() > MAX_BASIS_BYTES).then_some(problem::TOO_LONG);
                (text, Some(t.to_vec()), first)
            }
            many => {
                let joined = many
                    .iter()
                    .map(|l| String::from_utf8_lossy(l).into_owned())
                    .collect::<Vec<_>>()
                    .join(", ");
                (
                    trim(&joined).to_owned(),
                    None,
                    Some(problem::MULTIPLE_VALUES),
                )
            }
        },
        ReportedBasis::Metadata { basis, .. } => match basis {
            None | Some(Value::Null) => return None,
            Some(Value::String(s)) => {
                let t = trim(s);
                if t.is_empty() {
                    return None;
                }
                let first = (t.len() > MAX_BASIS_BYTES).then_some(problem::TOO_LONG);
                (t.to_owned(), Some(t.as_bytes().to_vec()), first)
            }
            Some(other) => (
                trim(&jcs_text(other)).to_owned(),
                None,
                Some(problem::NOT_A_STRING),
            ),
        },
    };
    let first = first.or_else(|| {
        text.chars()
            .any(|c| !((' '..='~').contains(&c) || c == '\t'))
            .then_some(problem::NOT_ASCII)
    });
    Some(ReceivedValue {
        raw: text.chars().take(MAX_BASIS_BYTES).collect(),
        payload,
        text,
        first,
    })
}

/// Parse the basis the reply carried in the outcome id's carrier, at
/// `received_at` (truncated to microseconds): the value-level rules, the
/// entries, the clock rules, and the delegate's signature against the
/// card's registered keys `jwks`.
pub fn parse(
    input: &ReportedBasis,
    outcome_id: &str,
    jwks: Option<&Value>,
    received_at: UtcDateTime,
) -> Parsed {
    let received_at = truncate_to_micros(received_at);
    let mut p = Parsed::new(Some(input.carrier()), Some(received_at));
    let received = received_value(input);
    let payload = received.as_ref().and_then(|v| v.payload.clone());
    if let Some(v) = received {
        let mut n = NormalForm {
            raw: v.raw,
            records: Vec::new(),
        };
        let found = v.first.or_else(|| entries(&mut p, &mut n, &v.text));
        p.body = Body::Received(n);
        if let Some(found) = found {
            p.problem = Some(found);
            p.drop_parsed_members();
        } else if p
            .as_of
            .is_some_and(|a| a > received_at + SignedDuration::from_secs(AS_OF_FUTURE_SKEW_SECONDS))
        {
            p.problem = Some(problem::AS_OF_IN_FUTURE);
        } else if let (Some(a), Some(e)) = (p.as_of, p.expires)
            && e < a
        {
            p.problem = Some(problem::EXPIRES_BEFORE_AS_OF);
        }
    }
    p.signature = match signature_values(input) {
        SignatureInput::Absent => p.reported().then(SignatureVerdict::absent),
        SignatureInput::Refused => Some(SignatureVerdict::invalid(None)),
        SignatureInput::One(token) => Some(verify_signature(
            token,
            payload.as_deref(),
            outcome_id,
            jwks,
        )),
    };
    if p.signature
        .as_ref()
        .is_some_and(|s| s.verdict == sig::INVALID)
        && p.problem.is_none()
    {
        p.problem = Some(problem::SIGNATURE_INVALID);
    }
    p
}

// ---------------------------------------------------------------------------
// The delegate's signature: a detached JWS over the basis value
// ---------------------------------------------------------------------------

enum SignatureInput<'a> {
    Absent,
    /// Received but not one value (two header lines, a non-string).
    Refused,
    One(&'a [u8]),
}

fn signature_values(input: &ReportedBasis) -> SignatureInput<'_> {
    match input {
        ReportedBasis::Header { signature, .. } => match signature.as_slice() {
            [] => SignatureInput::Absent,
            [one] if trim_bytes(one).is_empty() => SignatureInput::Absent,
            [one] => SignatureInput::One(one),
            _ => SignatureInput::Refused,
        },
        ReportedBasis::Metadata { signature, .. } => match signature {
            None | Some(Value::Null) => SignatureInput::Absent,
            Some(Value::String(s)) if trim(s).is_empty() => SignatureInput::Absent,
            Some(Value::String(s)) => SignatureInput::One(s.as_bytes()),
            Some(_) => SignatureInput::Refused,
        },
    }
}

fn canonical_b64u(text: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let raw = URL_SAFE_NO_PAD.decode(text).ok()?;
    (URL_SAFE_NO_PAD.encode(&raw) == text).then_some(raw)
}

/// A JSON object read with every member, duplicates kept (a protected
/// header with a duplicate member is refused).
struct Members(Vec<(String, Value)>);

impl<'de> serde::Deserialize<'de> for Members {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Members;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut a: A,
            ) -> Result<Members, A::Error> {
                let mut out = Vec::new();
                while let Some((k, v)) = a.next_entry::<String, Value>()? {
                    out.push((k, v));
                }
                Ok(Members(out))
            }
        }
        d.deserialize_map(V)
    }
}

/// The verdict on one received signature token. `payload` is the basis
/// value's bytes, `None` when there is none to verify against.
fn verify_signature(
    token: &[u8],
    payload: Option<&[u8]>,
    outcome_id: &str,
    jwks: Option<&Value>,
) -> SignatureVerdict {
    let bad = SignatureVerdict::invalid(None);
    let Some(payload) = payload else {
        return bad;
    };
    let token = trim_bytes(token);
    if token.len() > MAX_BASIS_SIGNATURE_BYTES {
        return bad;
    }
    let Ok(token) = std::str::from_utf8(token) else {
        return bad;
    };
    let Some((prot_b64, sig_b64)) = token.split_once("..") else {
        return bad;
    };
    let segment = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if !segment(prot_b64) || !segment(sig_b64) {
        return bad;
    }
    let (Some(prot), Some(signature)) = (canonical_b64u(prot_b64), canonical_b64u(sig_b64)) else {
        return bad;
    };
    let Ok(Members(members)) = serde_json::from_slice::<Members>(&prot) else {
        return bad;
    };
    let mut names: Vec<&str> = members.iter().map(|(k, _)| k.as_str()).collect();
    names.sort_unstable();
    if names != ["alg", "kid", "oid", "typ"] {
        return bad;
    }
    let get = |name: &str| {
        members
            .iter()
            .find(|(k, _)| k == name)
            .and_then(|(_, v)| v.as_str())
    };
    let (Some(alg), Some(kid), Some(typ), Some(oid)) =
        (get("alg"), get("kid"), get("typ"), get("oid"))
    else {
        return bad;
    };
    if typ != BASIS_SIGNATURE_TYP || oid != outcome_id {
        return bad;
    }
    let (algorithm, kty, crv) = match alg {
        "EdDSA" => (jsonwebtoken::Algorithm::EdDSA, "OKP", "Ed25519"),
        "ES256" => (jsonwebtoken::Algorithm::ES256, "EC", "P-256"),
        // `none`, every HMAC algorithm and anything else.
        _ => return bad,
    };
    let Some(key) = registered_key(jwks, kid) else {
        return bad;
    };
    let named = SignatureVerdict::invalid(Some(kid));
    let field = |name: &str| key.get(name).and_then(Value::as_str);
    if field("kty") != Some(kty)
        || field("crv") != Some(crv)
        || key.get("alg").is_some_and(|a| a.as_str() != Some(alg))
        || signature.len() != 64
    {
        return named;
    }
    let decoding = match (alg, field("x"), field("y")) {
        ("EdDSA", Some(x), _) => jsonwebtoken::DecodingKey::from_ed_components(x),
        ("ES256", Some(x), Some(y)) => jsonwebtoken::DecodingKey::from_ec_components(x, y),
        _ => return named,
    };
    let Ok(decoding) = decoding else {
        return named;
    };
    let signing_input = {
        use base64::Engine as _;
        format!(
            "{prot_b64}.{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload)
        )
    };
    match jsonwebtoken::crypto::verify(sig_b64, signing_input.as_bytes(), &decoding, algorithm) {
        Ok(true) => SignatureVerdict {
            verdict: sig::VERIFIED,
            kid: Some(kid.to_owned()),
        },
        _ => named,
    }
}

/// The key of the card's registered set `jwks` that `kid` names. Only a
/// key id the card registered is ever sealed.
fn registered_key<'v>(jwks: Option<&'v Value>, kid: &str) -> Option<&'v Map<String, Value>> {
    let keys = jwks?.get("keys")?.as_array()?;
    if keys.len() > MAX_OUTCOME_SIGNING_KEYS {
        return None;
    }
    keys.iter()
        .filter_map(Value::as_object)
        .find(|k| k.get("kid").and_then(Value::as_str) == Some(kid))
        .filter(|_| is_signing_kid(kid))
}

/// A registered key's id: `[A-Za-z0-9._-]{1,64}` (the card validation's).
pub fn is_signing_kid(kid: &str) -> bool {
    is_token(kid, 64, b"")
}

// ---------------------------------------------------------------------------
// Judge
// ---------------------------------------------------------------------------

/// A judged (or unjudged) basis.
#[derive(Debug)]
pub struct BasisJudgement {
    /// One of [`bc::ALL`]; `None` when not judged (the outcome is not
    /// declared).
    pub conformance: Option<&'static str>,
    problem: Option<&'static str>,
    expires_effective: Option<UtcDateTime>,
    missing: Vec<&'static str>,
    parsed: Parsed,
}

impl BasisJudgement {
    /// The problem of an `invalid` basis (parse stage or judged).
    pub fn problem(&self) -> Option<&'static str> {
        self.problem
    }

    /// The effective expiry a caller may rely on.
    pub fn expires_effective(&self) -> Option<UtcDateTime> {
        self.expires_effective
    }

    /// Whether sealing it needs the record-id key: a basis value was
    /// received in this reply.
    pub fn needs_key(&self) -> bool {
        matches!(self.parsed.body, Body::Received(_))
    }

    /// The text the gateway hands the caller: from the clear records in
    /// memory, the effective expiry; only for `ok`, `capped` and `missing`.
    pub fn caller_text(&self) -> Option<String> {
        if !matches!(self.conformance, Some(bc::OK | bc::CAPPED | bc::MISSING)) {
            return None;
        }
        let Body::Received(n) = &self.parsed.body else {
            return None;
        };
        let mut parts: Vec<String> = n
            .records
            .iter()
            .map(|r| format!("record={}:{}@{}", r.kind, r.id, r.version))
            .collect();
        if let Some(a) = &self.parsed.as_of {
            parts.push(format!("as_of={}", canonical(a)));
        }
        if let Some(r) = &self.parsed.ruleset {
            parts.push(format!("ruleset={r}"));
        }
        if let Some(e) = &self.expires_effective {
            parts.push(format!("expires={}", canonical(e)));
        }
        (!parts.is_empty()).then(|| parts.join("; "))
    }
}

fn done(
    parsed: Parsed,
    conformance: &'static str,
    problem: Option<&'static str>,
    expires_effective: Option<UtcDateTime>,
    missing: Vec<&'static str>,
) -> BasisJudgement {
    BasisJudgement {
        conformance: Some(conformance),
        problem,
        expires_effective,
        missing,
        parsed,
    }
}

/// Judge a parsed basis against the catalogue outcome's spec (`None`: the
/// outcome declares no basis; it is still capped at a run's lifetime).
/// Only for an outcome the catalogue declares.
pub fn judge(parsed: Parsed, spec: Option<&BasisSpec>) -> BasisJudgement {
    let require: &[&'static str] = spec.map_or(&[], |s| s.require.as_slice());
    let max_validity =
        SignedDuration::from_secs(spec.map_or(MAX_VALIDITY_SECONDS, |s| s.max_validity_seconds));
    if let Some(found) = parsed.problem {
        return done(parsed, bc::INVALID, Some(found), None, Vec::new());
    }
    if !parsed.reported() {
        return if require.is_empty() {
            done(parsed, bc::NONE, None, None, Vec::new())
        } else {
            done(parsed, bc::MISSING, None, None, require.to_vec())
        };
    }
    if spec.is_some_and(|s| s.require_signature)
        && parsed
            .signature
            .as_ref()
            .is_some_and(|s| s.verdict == sig::ABSENT)
    {
        return done(
            parsed,
            bc::INVALID,
            Some(problem::SIGNATURE_REQUIRED),
            None,
            Vec::new(),
        );
    }
    let base = parsed.as_of.or(parsed.received_at);
    let limit = base.map(|b| b + max_validity);
    let eff = match (parsed.expires, parsed.as_of) {
        (Some(e), _) => limit.map(|l| e.min(l)),
        (None, Some(a)) => Some(a + max_validity),
        (None, None) => None,
    };
    let present = |f: &str| match f {
        "record" => parsed.record_count() > 0,
        "as_of" => parsed.as_of.is_some(),
        "ruleset" => parsed.ruleset.is_some(),
        _ => parsed.expires.is_some(),
    };
    let absent: Vec<&'static str> = require.iter().copied().filter(|f| !present(f)).collect();
    if !absent.is_empty() {
        return done(parsed, bc::MISSING, None, eff, absent);
    }
    let capped = matches!((parsed.expires, limit), (Some(e), Some(l)) if e > l);
    done(
        parsed,
        if capped { bc::CAPPED } else { bc::OK },
        None,
        eff,
        Vec::new(),
    )
}

/// The conformance of a declared outcome that carries no basis at all (an
/// outcome a segment's own steps reported): `missing` when the spec
/// requires fields, else `none`.
pub fn not_reported_conformance(spec: Option<&BasisSpec>) -> &'static str {
    if spec.is_some_and(|s| !s.require.is_empty()) {
        bc::MISSING
    } else {
        bc::NONE
    }
}

/// A basis whose outcome the catalogue does not declare: its parse results
/// are kept, nothing is judged.
pub fn unjudged(parsed: Parsed) -> BasisJudgement {
    BasisJudgement {
        conformance: None,
        problem: parsed.problem,
        expires_effective: None,
        missing: Vec::new(),
        parsed,
    }
}

// ---------------------------------------------------------------------------
// Seal
// ---------------------------------------------------------------------------

/// What is written: the sealed object (`outcome_basis`), the clear object
/// (`outcome_basis_clear`), and the conformance.
#[derive(Debug, Clone, PartialEq)]
pub struct SealedBasis {
    pub conformance: Option<&'static str>,
    pub stored: Option<Value>,
    pub clear: Option<Value>,
    /// What the caller is handed (`X-Brutor-Outcome-Basis`,
    /// `brutor.outcome.basis`): only for `ok`, `capped` and `missing`.
    pub caller_text: Option<String>,
}

/// How the sealed object's keyed hashes are had.
enum Sealing<'k> {
    /// Computed under the record-id key.
    Key(&'k RecordIdKey, &'k str),
    /// A basis value was received and the key cannot be had.
    KeyUnavailable,
    /// Copied from a stored object (re-judgement).
    Stored,
}

/// The ONE builder of the sealed form (`proxy_logs.outcome_basis`, the
/// segments' `outcome_basis`): carrier, clock, the signature verdict, the
/// keyed hashes and the parsed members; members that do not apply are
/// absent. A clear record id or the raw text is never written here.
fn sealed_object(j: &BasisJudgement, sealing: Sealing<'_>) -> Value {
    let p = &j.parsed;
    let mut m = Map::new();
    if let Some(c) = p.carrier {
        m.insert("carrier".into(), json!(c.as_str()));
    }
    if let Some(t) = &p.received_at {
        m.insert("received_at".into(), json!(canonical(t)));
    }
    if let Some(s) = &p.signature {
        m.insert("basis_signature".into(), s.to_json());
    }
    if matches!(sealing, Sealing::KeyUnavailable) {
        m.insert("problem".into(), json!(problem::RECORD_KEY_UNAVAILABLE));
        return Value::Object(m);
    }
    let records: Vec<Value> = match (&p.body, &sealing) {
        (Body::Received(n), Sealing::Key(k, tenant)) => {
            m.insert(
                "raw_hmac".into(),
                json!(record_id::seal_raw(k, tenant, &n.raw)),
            );
            n.records
                .iter()
                .map(|r| {
                    json!({
                        "kind": r.kind,
                        "id_hmac": record_id::seal_record(k, tenant, &r.kind, &r.id).into_string(),
                        "version": r.version,
                    })
                })
                .collect()
        }
        (
            Body::Stored {
                raw_hmac, records, ..
            },
            _,
        ) => {
            if let Some(h) = raw_hmac {
                m.insert("raw_hmac".into(), json!(h));
            }
            records
                .iter()
                .map(|r| json!({"kind": r.kind, "id_hmac": r.id_hmac.as_str(), "version": r.version}))
                .collect()
        }
        _ => Vec::new(),
    };
    if let Some(found) = j.problem {
        m.insert("problem".into(), json!(found));
    }
    if !records.is_empty() {
        m.insert("records".into(), Value::Array(records));
    }
    if let Some(a) = &p.as_of {
        m.insert("as_of".into(), json!(canonical(a)));
    }
    if let Some(r) = &p.ruleset {
        m.insert("ruleset".into(), json!(r));
    }
    if let Some(e) = &p.expires {
        m.insert("expires".into(), json!(canonical(e)));
    }
    if let Some(e) = &j.expires_effective
        && matches!(j.conformance, Some(bc::OK | bc::CAPPED | bc::MISSING))
    {
        m.insert("expires_effective".into(), json!(canonical(e)));
    }
    if j.conformance == Some(bc::MISSING) {
        m.insert("missing".into(), json!(j.missing));
    }
    Value::Object(m)
}

/// Seal a judged basis received in this reply. `key` is the tenant's
/// current record-id key, or why it cannot be had: a received value is then
/// `invalid` (`record_key_unavailable`) and only the clear object keeps it.
/// A basis that was not received needs no key.
pub fn seal(
    j: &BasisJudgement,
    key: Result<&RecordIdKey, &record_id::KeyUnavailable>,
    tenant: &str,
) -> SealedBasis {
    let Body::Received(n) = &j.parsed.body else {
        return SealedBasis {
            conformance: j.conformance,
            stored: Some(sealed_object(j, Sealing::Stored)),
            clear: None,
            caller_text: None,
        };
    };
    let clear = {
        let mut c = Map::new();
        c.insert("raw".into(), json!(n.raw));
        if !n.records.is_empty() {
            let records: Vec<Value> = n
                .records
                .iter()
                .map(|r| json!({"kind": r.kind, "id": r.id, "version": r.version}))
                .collect();
            c.insert("records".into(), Value::Array(records));
        }
        Some(Value::Object(c))
    };
    match key {
        Ok(k) => SealedBasis {
            conformance: j.conformance,
            stored: Some(sealed_object(j, Sealing::Key(k, tenant))),
            clear,
            caller_text: j.caller_text(),
        },
        // Nothing unsealable is handed on: invalid, no caller text.
        Err(_) => SealedBasis {
            conformance: j.conformance.map(|_| bc::INVALID),
            stored: Some(sealed_object(j, Sealing::KeyUnavailable)),
            clear,
            caller_text: None,
        },
    }
}

/// The sealed object of a re-judged stored basis (no key: its hashes are
/// copied). Never a clear object.
pub fn resealed(j: &BasisJudgement) -> SealedBasis {
    SealedBasis {
        conformance: j.conformance,
        stored: Some(sealed_object(j, Sealing::Stored)),
        clear: None,
        caller_text: None,
    }
}

// ---------------------------------------------------------------------------
// Reading a sealed object back
// ---------------------------------------------------------------------------

const SEALED_MEMBERS: [&str; 11] = [
    "carrier",
    "received_at",
    "basis_signature",
    "raw_hmac",
    "problem",
    "records",
    "as_of",
    "ruleset",
    "expires",
    "expires_effective",
    "missing",
];

fn unreadable(v: &Value) -> Parsed {
    // What can still be read is kept; the rest is gone (fail closed).
    let obj = v.as_object();
    let carrier = obj
        .and_then(|o| o.get("carrier"))
        .and_then(Value::as_str)
        .and_then(Carrier::parse);
    let received_at = obj
        .and_then(|o| o.get("received_at"))
        .and_then(parse_canonical);
    let raw_hmac = obj
        .and_then(|o| o.get("raw_hmac"))
        .and_then(Value::as_str)
        .filter(|h| h.starts_with("rraw1:") && record_id::key_kid(h).is_some())
        .map(str::to_owned);
    let mut p = Parsed::new(carrier, received_at);
    p.body = Body::Stored {
        received: raw_hmac.is_some(),
        raw_hmac,
        records: Vec::new(),
    };
    p.problem = Some(problem::UNREADABLE);
    p
}

fn read_signature(v: &Value) -> Option<SignatureVerdict> {
    let o = v.as_object()?;
    if o.keys().any(|k| k != "verdict" && k != "kid") {
        return None;
    }
    let verdict = *sig::ALL
        .iter()
        .find(|s| o.get("verdict").and_then(Value::as_str) == Some(**s))?;
    let kid = match o.get("kid") {
        None => None,
        Some(Value::String(k)) if is_signing_kid(k) && verdict != sig::ABSENT => Some(k.clone()),
        Some(_) => return None,
    };
    if verdict == sig::VERIFIED && kid.is_none() {
        return None;
    }
    Some(SignatureVerdict { verdict, kid })
}

fn read_stored(v: &Value) -> Option<Parsed> {
    let o = v.as_object()?;
    if o.keys().any(|k| !SEALED_MEMBERS.contains(&k.as_str())) {
        return None;
    }
    let carrier = Carrier::parse(o.get("carrier")?.as_str()?)?;
    let received_at = parse_canonical(o.get("received_at")?)?;
    let mut p = Parsed::new(Some(carrier), Some(received_at));
    let raw_hmac = match o.get("raw_hmac") {
        None => None,
        Some(h) => {
            let h = h.as_str()?;
            (h.starts_with("rraw1:") && record_id::key_kid(h).is_some()).then_some(())?;
            Some(h.to_owned())
        }
    };
    let stored_problem = match o.get("problem") {
        None => None,
        Some(x) => Some(*problem::ALL.iter().find(|p| x.as_str() == Some(**p))?),
    };
    let records = match o.get("records") {
        None => Vec::new(),
        Some(rs) => {
            let rs = rs.as_array()?;
            if !(1..=MAX_BASIS_RECORDS).contains(&rs.len()) {
                return None;
            }
            let mut out: Vec<SealedRecord> = Vec::with_capacity(rs.len());
            for r in rs {
                let r = r.as_object()?;
                if r.len() != 3 {
                    return None;
                }
                let kind = r.get("kind")?.as_str().filter(|k| is_kind(k))?;
                let version = r.get("version")?.as_str().filter(|v| is_version(v))?;
                let id_hmac = SealedRecordId::parse(r.get("id_hmac")?.as_str()?)?;
                out.push(SealedRecord {
                    kind: kind.to_owned(),
                    id_hmac,
                    version: version.to_owned(),
                });
            }
            out
        }
    };
    let time = |name: &str| -> Option<Option<UtcDateTime>> {
        match o.get(name) {
            None => Some(None),
            Some(t) => parse_canonical(t).map(Some),
        }
    };
    p.as_of = time("as_of")?;
    p.expires = time("expires")?;
    time("expires_effective")?;
    p.ruleset = match o.get("ruleset") {
        None => None,
        Some(r) => Some(r.as_str().filter(|r| is_ruleset(r))?.to_owned()),
    };
    if let Some(missing) = o.get("missing") {
        let listed: Vec<&str> = missing
            .as_array()?
            .iter()
            .map(Value::as_str)
            .collect::<Option<_>>()?;
        let canonical_order: Vec<&str> = BASIS_FIELDS
            .iter()
            .copied()
            .filter(|f| listed.contains(f))
            .collect();
        if listed.is_empty() || listed != canonical_order {
            return None;
        }
    }
    p.signature = match o.get("basis_signature") {
        None => None,
        Some(s) => Some(read_signature(s)?),
    };
    // `signature_required` was a judgement against a catalogue: judged again.
    p.problem = stored_problem.filter(|x| *x != problem::SIGNATURE_REQUIRED);
    let received = raw_hmac.is_some() || stored_problem == Some(problem::RECORD_KEY_UNAVAILABLE);
    p.body = Body::Stored {
        raw_hmac,
        records,
        received,
    };
    Some(p)
}

/// Read a stored sealed object back: exactly the sealed shape. Anything
/// else (an unknown member, a wrong type, a timestamp not in the canonical
/// form, a clear `id` or `raw`, a keyed hash of the wrong form) is
/// `invalid` (`unreadable`), keeping the carrier, clock and raw digest when
/// they read.
pub fn from_stored(v: &Value) -> Parsed {
    read_stored(v).unwrap_or_else(|| unreadable(v))
}

#[cfg(test)]
#[path = "outcome_basis_tests.rs"]
mod tests;
