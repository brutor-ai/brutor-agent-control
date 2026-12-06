// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Secret redaction: everything `brutor` writes passes through one
//! [`Redactor`] first: every renderer (table, YAML, JSON, JSON Lines), the
//! error document and the `--verbose` log.
//!
//! Three layers, each sufficient on its own for what it covers:
//!
//! 1. **Known secrets.** Every credential the process holds (the session or
//!    token it signed in with, a runtime key, a secret read from stdin) is
//!    [registered](Redactor::register); any occurrence of it in any string is
//!    cut out, whatever field or message carries it.
//! 2. **Credential shapes.** `Bearer`/`Basic` credentials, JSON Web Tokens and
//!    Brutor's prefixed tokens are recognised in any string.
//! 3. **Secret-bearing names.** In a document, the string value of a field
//!    whose name says it carries a secret (`password`, `client_secret`,
//!    `api_key`, `access_token`, ...) is replaced, unless the name only
//!    describes one (`token_prefix`, `secret_ref`, `password_set`,
//!    `key_id`, `expires_at`): see [`is_secret_name`]. In the `--verbose`
//!    log, the `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`
//!    and API-key headers and secret-named query parameters are replaced.
//!
//! Only strings are replaced: a number or a boolean (`password_set: true`)
//! is never a secret.

use std::borrow::Cow;
use std::sync::{PoisonError, RwLock};

use regex::Regex;
use serde_json::Value;
use zeroize::Zeroizing;

/// What a redacted value is replaced with.
pub const REDACTED: &str = "[redacted]";

/// A registered secret shorter than this is not scrubbed from text: cutting
/// every occurrence of three characters out of a document would destroy it,
/// and no Brutor credential is that short.
pub const MIN_SCRUBBED_LEN: usize = 8;

/// The headers whose value is a credential.
const SECRET_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-brutor-token",
    "x-auth-token",
];

/// Words that make a name secret-bearing when they are one of its words.
const SECRET_WORDS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "secret",
    "secrets",
    "token",
    "tokens",
    "jwt",
    "bearer",
    "apikey",
    "credential",
    "credentials",
    "authorization",
    "cookie",
    "cookies",
    "otp",
    "totp",
    "dsn",
    "handle",
];

/// Words that, before `key` or `keys`, make it a secret (`api_key`, `private_key`).
const KEY_QUALIFIERS: &[&str] = &[
    "api",
    "private",
    "secret",
    "access",
    "signing",
    "client",
    "encryption",
    "runtime",
    "session",
    "master",
    "license",
    "licence",
];

/// Last words that make a name describe a secret rather than carry one
/// (`token_prefix`, `secret_ref`, `password_set`, `key_id`, `token_expires_at`).
const DESCRIPTIVE_WORDS: &[&str] = &[
    "id",
    "ids",
    "prefix",
    "suffix",
    "hint",
    "last4",
    "fingerprint",
    "fingerprints",
    "digest",
    "ref",
    "refs",
    "name",
    "names",
    "kind",
    "type",
    "types",
    "set",
    "configured",
    "present",
    "required",
    "status",
    "source",
    "sources",
    "at",
    "count",
    "length",
    "len",
    "version",
    "policy",
    "url",
    "uri",
    "endpoint",
    "path",
    "env",
    "var",
    "field",
    "fields",
    "header",
    "scope",
    "scopes",
    "ttl",
    "lifetime",
    "expiry",
    "expires",
    "description",
    "label",
];

/// The words of a field, parameter or header name, lower-case:
/// `clientSecret` and `client-secret` are `client`, `secret`.
fn words(name: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut prev_lower_or_digit = false;
    for c in name.chars() {
        if !c.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                words.push(std::mem::take(&mut cur));
            }
            prev_lower_or_digit = false;
            continue;
        }
        if c.is_ascii_uppercase() && prev_lower_or_digit && !cur.is_empty() {
            words.push(std::mem::take(&mut cur));
        }
        prev_lower_or_digit = c.is_ascii_lowercase() || c.is_ascii_digit();
        cur.push(c.to_ascii_lowercase());
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

/// Whether the last word of `name` only describes a secret.
fn descriptive(words: &[String]) -> bool {
    words
        .last()
        .is_some_and(|w| DESCRIPTIVE_WORDS.contains(&w.as_str()))
        || words
            .first()
            .is_some_and(|w| matches!(w.as_str(), "has" | "is" | "needs" | "requires" | "uses"))
}

/// Whether a field, parameter or header of this name carries a secret.
pub fn is_secret_name(name: &str) -> bool {
    let words = words(name);
    if words.is_empty() || descriptive(&words) {
        return false;
    }
    let joined: String = words.concat();
    if ["password", "passwd", "secret", "apikey", "passphrase"]
        .iter()
        .any(|f| joined.contains(f))
    {
        return true;
    }
    words.iter().enumerate().any(|(i, w)| {
        SECRET_WORDS.contains(&w.as_str())
            || (matches!(w.as_str(), "key" | "keys")
                && i > 0
                && KEY_QUALIFIERS.contains(&words[i - 1].as_str()))
    })
}

/// Whether a name below a secret-bearing field is plain metadata (an object
/// under `credentials` keeps its `id` and `name`).
fn is_metadata_name(name: &str) -> bool {
    let words = words(name);
    descriptive(&words)
        || words.last().is_some_and(|w| {
            matches!(
                w.as_str(),
                "created" | "updated" | "enabled" | "active" | "owner" | "group" | "tenant"
            )
        })
}

/// The credential shapes recognised in any text.
struct Shapes {
    /// `Bearer <credential>`, `Basic <credential>`: the scheme stays.
    scheme: Option<Regex>,
    /// A JSON Web Token (three base64url parts, the first two JSON objects).
    jwt: Option<Regex>,
    /// Brutor's prefixed tokens (service accounts, CLI sessions, run handles,
    /// gateway codes, integrations, device codes).
    prefixed: Option<Regex>,
}

/// The patterns are literals of this file, held valid by a test: `None` (a
/// pattern that does not compile) is unreachable.
fn shapes() -> &'static Shapes {
    static SHAPES: std::sync::OnceLock<Shapes> = std::sync::OnceLock::new();
    SHAPES.get_or_init(|| Shapes {
        scheme: Regex::new(r"\b(Bearer|Basic)(\s+)([A-Za-z0-9._~+/=-]{12,})").ok(),
        jwt: Regex::new(r"\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*").ok(),
        prefixed: Regex::new(
            r"\b(?:bsa|bcs|brr|gwc|bdc|brt|brutor_int|sk_brutor_api)_[A-Za-z0-9_-]{16,}",
        )
        .ok(),
    })
}

/// The redactor of one process.
#[derive(Default)]
pub struct Redactor {
    secrets: RwLock<Vec<Zeroizing<String>>>,
}

impl std::fmt::Debug for Redactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let n = self
            .secrets
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("Redactor").field("secrets", &n).finish()
    }
}

impl Redactor {
    /// A redactor that knows no secret yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Cut `secret` out of everything written from now on. A secret shorter
    /// than [`MIN_SCRUBBED_LEN`] is still caught by its field name, not as text.
    pub fn register(&self, secret: &str) {
        if secret.len() < MIN_SCRUBBED_LEN {
            return;
        }
        let mut secrets = self.secrets.write().unwrap_or_else(PoisonError::into_inner);
        if !secrets.iter().any(|s| s.as_str() == secret) {
            secrets.push(Zeroizing::new(secret.to_owned()));
            // Longest first: a secret that contains another is cut whole.
            secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
        }
    }

    /// `text` with every known secret and credential shape replaced.
    pub fn text<'a>(&self, text: &'a str) -> Cow<'a, str> {
        let mut out = Cow::Borrowed(text);
        {
            let secrets = self.secrets.read().unwrap_or_else(PoisonError::into_inner);
            for s in secrets.iter() {
                if out.contains(s.as_str()) {
                    out = Cow::Owned(out.replace(s.as_str(), REDACTED));
                }
            }
        }
        let shapes = shapes();
        if let Some(scheme) = &shapes.scheme
            && scheme.is_match(&out)
        {
            // A credential has a character no word has (a digit, `.`, `=`,
            // ...): `Basic authentication` is prose, `Basic dXNlcjE6cA==` is not.
            let replaced = scheme.replace_all(&out, |c: &regex::Captures<'_>| {
                let credential = &c[3];
                if credential.chars().all(|ch| ch.is_ascii_alphabetic()) {
                    c[0].to_owned()
                } else {
                    format!("{}{}{REDACTED}", &c[1], &c[2])
                }
            });
            out = Cow::Owned(replaced.into_owned());
        }
        for re in [&shapes.jwt, &shapes.prefixed].into_iter().flatten() {
            if re.is_match(&out) {
                out = Cow::Owned(re.replace_all(&out, REDACTED).into_owned());
            }
        }
        out
    }

    /// Redact a document in place (the value a renderer is about to write).
    pub fn value(&self, value: &mut Value) {
        self.walk(value, false);
    }

    fn walk(&self, value: &mut Value, secret: bool) {
        match value {
            Value::String(s) => {
                if secret {
                    REDACTED.clone_into(s);
                } else if let Cow::Owned(r) = self.text(s) {
                    *s = r;
                }
            }
            Value::Array(items) => items.iter_mut().for_each(|v| self.walk(v, secret)),
            Value::Object(map) => {
                let entries = std::mem::take(map);
                for (k, mut v) in entries {
                    let below =
                        is_secret_name(&k) || (secret && !is_metadata_name(&k) && k != "kind");
                    self.walk(&mut v, below);
                    map.insert(self.text(&k).into_owned(), v);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }

    /// A request or response header's value as the `--verbose` log shows it.
    pub fn header<'a>(&self, name: &str, value: &'a str) -> Cow<'a, str> {
        let lower = name.to_ascii_lowercase();
        if SECRET_HEADERS.contains(&lower.as_str()) || is_secret_name(name) {
            Cow::Borrowed(REDACTED)
        } else {
            self.text(value)
        }
    }

    /// A URL as the `--verbose` log shows it: no password in the authority,
    /// no secret-named query parameter's value, no known secret.
    pub fn url(&self, url: &str) -> String {
        let Ok(mut parsed) = url::Url::parse(url) else {
            return self.text(url).into_owned();
        };
        if parsed.password().is_some() {
            let _ = parsed.set_password(Some(REDACTED));
        }
        if parsed.query().is_some() {
            let pairs: Vec<(String, String)> = parsed
                .query_pairs()
                .map(|(k, v)| {
                    let v = if is_secret_name(&k) {
                        REDACTED.to_owned()
                    } else {
                        v.into_owned()
                    };
                    (k.into_owned(), v)
                })
                .collect();
            parsed.query_pairs_mut().clear().extend_pairs(pairs);
        }
        self.text(parsed.as_str()).into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn secret_names() {
        for n in [
            "password",
            "new_password",
            "clientSecret",
            "client-secret",
            "api_key",
            "apiKey",
            "x-api-key",
            "private_key",
            "access_token",
            "refresh_token",
            "token",
            "credentials",
            "authorization",
            "totp",
            "mypassword",
            "run_handle",
            "signing_key",
            "dsn",
        ] {
            assert!(is_secret_name(n), "{n}");
        }
        for n in [
            "token_prefix",
            "secret_ref",
            "secretRef",
            "password_set",
            "has_password",
            "key_id",
            "key",
            "keys",
            "token_expires_at",
            "name",
            "user_code",
            "monkey",
            "keyboard",
            "token_url",
            "api_key_id",
            "credential_kind",
            "status",
            "id",
        ] {
            assert!(!is_secret_name(n), "{n}");
        }
    }

    #[test]
    fn the_shapes_compile() {
        let s = shapes();
        assert!(s.scheme.is_some() && s.jwt.is_some() && s.prefixed.is_some());
        let r = Redactor::new();
        assert_eq!(r.text("nothing here"), "nothing here");
        assert!(matches!(r.text("nothing here"), Cow::Borrowed(_)));
    }

    #[test]
    fn a_runtime_key_is_cut_from_any_text_and_its_prefix_kept() {
        let r = Redactor::new();
        let key = "sk_brutor_api_Q7vX2mP9kL4nR8tW1yZ6bC3dF5gH0jKa";
        assert_eq!(
            r.text(&format!("rotated to {key}.")),
            format!("rotated to {REDACTED}.")
        );
        assert_eq!(
            r.text("prefix sk_brutor_api_Q7vX2m"),
            "prefix sk_brutor_api_Q7vX2m"
        );
    }

    #[test]
    fn registered_secrets_are_cut_from_any_text() {
        let r = Redactor::new();
        r.register("s3cr3t-value-123");
        r.register("short");
        assert_eq!(
            r.text("the key s3cr3t-value-123 failed, short stays"),
            "the key [redacted] failed, short stays"
        );
        r.register("s3cr3t-value-123");
        assert!(format!("{r:?}").contains("secrets: 1"));
    }

    #[test]
    fn a_longer_secret_containing_a_shorter_one_is_cut_whole() {
        let r = Redactor::new();
        r.register("abcdefgh");
        r.register("abcdefgh-ijklmnop");
        assert_eq!(r.text("x abcdefgh-ijklmnop y"), "x [redacted] y");
    }

    #[test]
    fn credential_shapes_are_recognised() {
        let r = Redactor::new();
        assert_eq!(
            r.text("Authorization: Bearer abc.def-ghi_jkl"),
            "Authorization: Bearer [redacted]"
        );
        assert_eq!(r.text("Basic dXNlcjpwYXNzd29yZA=="), "Basic [redacted]");
        assert_eq!(
            r.text("Basic authentication is off"),
            "Basic authentication is off"
        );
        assert_eq!(r.text("token validation failed"), "token validation failed");
        assert_eq!(
            r.text("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.sig-nat_ure ok"),
            "jwt [redacted] ok"
        );
        assert_eq!(r.text("token bsa_0123456789abcdefXYZ"), "token [redacted]");
        assert_eq!(r.text("id bsa_0123456789abcdefXYZ"), "id [redacted]");
        assert_eq!(r.text("prefix bsa_0123"), "prefix bsa_0123");
        assert_eq!(r.text("a bearer of news"), "a bearer of news");
    }

    #[test]
    fn documents_lose_secret_fields_and_keep_their_description() {
        let r = Redactor::new();
        r.register("known-secret-xyz");
        let mut v = json!({
            "name": "prod",
            "password": "hunter22",
            "password_set": true,
            "token_prefix": "bcs_ab12",
            "client_secret": {"value": "x", "id": "keep"},
            "credentials": [{"id": "c1", "name": "gh", "value": "ghp_x"}],
            "secret_ref": {"env": "OPENAI_KEY"},
            "secrets": ["a", "b"],
            "note": "uses known-secret-xyz",
            "count": 3,
            "nested": {"apiKey": "k", "known-secret-xyz": 1},
        });
        r.value(&mut v);
        assert_eq!(
            v,
            json!({
                "name": "prod",
                "password": REDACTED,
                "password_set": true,
                "token_prefix": "bcs_ab12",
                "client_secret": {"value": REDACTED, "id": "keep"},
                "credentials": [{"id": "c1", "name": "gh", "value": REDACTED}],
                "secret_ref": {"env": "OPENAI_KEY"},
                "secrets": [REDACTED, REDACTED],
                "note": "uses [redacted]",
                "count": 3,
                "nested": {"apiKey": REDACTED, "[redacted]": 1},
            })
        );
    }

    #[test]
    fn headers_and_urls() {
        let r = Redactor::new();
        for h in [
            "Authorization",
            "cookie",
            "Set-Cookie",
            "X-Api-Key",
            "X-Brutor-Token",
        ] {
            assert_eq!(r.header(h, "anything"), REDACTED, "{h}");
        }
        assert_eq!(r.header("Accept", "application/json"), "application/json");
        assert_eq!(
            r.header("X-Debug", "Bearer abc123defghijk"),
            "Bearer [redacted]"
        );
        assert_eq!(
            r.url("https://u:p4ss@cp.example/v1/x?access_token=abc&limit=5"),
            "https://u:%5Bredacted%5D@cp.example/v1/x?access_token=%5Bredacted%5D&limit=5"
        );
        assert_eq!(
            r.url("not a url Bearer abc123def456"),
            "not a url Bearer [redacted]"
        );
    }
}
