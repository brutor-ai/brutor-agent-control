// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The upstream URL of an MCP server
//!
//! An MCP server row holds a `base_url` and an `mcp_endpoint_path`, both
//! written by a tenant administrator. Joined as strings, a path such as
//! `@169.254.169.254/latest` turns the base's host into user-info and makes
//! the IP literal the host (`https://a.example@169.254.169.254/latest`), so a
//! check of `base_url` alone judges a destination the request never goes to.
//!
//! Every sender of a request to an MCP server's upstream (the proxy, OAuth
//! capability discovery, the Portal's MCP App fetch) builds its URL here:
//!
//! * the endpoint path must be a plain path ([`check_endpoint_path`]): no
//!   user-info, query, fragment, `\`, empty or dot-segment, control
//!   character or escape of a delimiter;
//! * the path is joined onto the base with a URL parser, never by string
//!   concatenation, and the joined URL must keep the base's origin (scheme,
//!   host and port);
//! * the joined URL, not the base, is judged by the outbound policy.
//!
//! The Control Plane refuses the same endpoint paths when they are saved
//! (`app/services/outbound_policy.py`, `check_mcp_endpoint_path`).

use crate::services::outbound_policy::Denied;

/// Refusal reasons.
const REASON_PATH: &str = "the MCP endpoint path is not a plain path";
const REASON_SUB_PATH: &str = "the sub-path cannot be forwarded";
const REASON_BASE: &str = "the MCP server's base URL is not an http(s) URL with a host";
const REASON_ORIGIN: &str = "the joined URL leaves the MCP server's origin";

/// Whether `path`, a stored `mcp_endpoint_path`, is a plain path: empty, or
/// segments of RFC 3986 path characters (letters, digits, `-._~!$&'()*+,;=:`
/// and `%XX` escapes) separated by single `/`, with an optional leading `/`.
/// Refused: `@` (user-info), `?`, `#`, `\`, `//`, a dot-segment or a control
/// character in any decoding (`services::dot_segments`), and an escape of
/// `/`, `\`, `?`, `#`, `[`, `]`, `@` or `%`.
pub fn check_endpoint_path(path: &str) -> Result<(), &'static str> {
    if path.is_empty() || path == "/" {
        return Ok(());
    }
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            let (Some(h), Some(l)) = (
                bytes.get(i + 1).and_then(|c| (*c as char).to_digit(16)),
                bytes.get(i + 2).and_then(|c| (*c as char).to_digit(16)),
            ) else {
                return Err(REASON_PATH);
            };
            let decoded = (h * 16 + l) as u8;
            if decoded < 0x20
                || decoded == 0x7f
                || matches!(
                    decoded,
                    b'/' | b'\\' | b'?' | b'#' | b'[' | b']' | b'@' | b'%'
                )
            {
                return Err(REASON_PATH);
            }
            i += 3;
            continue;
        }
        let plain = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b':'
                    | b'/'
            );
        if !plain {
            return Err(REASON_PATH);
        }
        i += 1;
    }
    let inner = path.strip_prefix('/').unwrap_or(path);
    let inner = inner.strip_suffix('/').unwrap_or(inner);
    if inner.is_empty() || inner.split('/').any(str::is_empty) {
        return Err(REASON_PATH);
    }
    if !crate::services::dot_segments::is_forwardable_sub_path(inner) {
        return Err(REASON_PATH);
    }
    Ok(())
}

/// The URL a request to the MCP server at `base_url` goes to: the base with
/// `endpoint_path` (the canonical client URL, `sub_path` `None` or empty),
/// or with `sub_path` (a client's REST-style sub-path, which replaces the
/// endpoint path), joined onto the base's path with one `/`. The base's
/// query is kept. `Err`: a path that is not a plain path, a base that is no
/// http(s) URL, a joined URL that leaves the base's origin, or a destination
/// the outbound policy refuses (the joined URL is judged).
pub fn target(
    base_url: &str,
    endpoint_path: Option<&str>,
    sub_path: Option<&str>,
) -> Result<reqwest::Url, Denied> {
    let refused = |reason: &'static str| Denied {
        host: host_of(base_url),
        reason,
        of_a_tenant: false,
        of_a_link: false,
        network: None,
    };
    let base = reqwest::Url::parse(base_url.trim()).map_err(|_| refused(REASON_BASE))?;
    if !matches!(base.scheme(), "http" | "https") || base.host_str().is_none() {
        return Err(refused(REASON_BASE));
    }
    let suffix = match sub_path.filter(|p| !p.is_empty()) {
        Some(sub) => {
            // Already refused by the route (`dot_segments`); judged again
            // here so no other caller can join one.
            if !crate::services::dot_segments::is_forwardable_sub_path(sub) {
                return Err(refused(REASON_SUB_PATH));
            }
            Suffix::Sub(sub)
        }
        None => {
            let path = endpoint_path.unwrap_or("");
            check_endpoint_path(path).map_err(refused)?;
            Suffix::Endpoint(path)
        }
    };
    let mut joined = base.clone();
    let base_path = base.path().trim_end_matches('/');
    match suffix {
        Suffix::Endpoint("") => {}
        Suffix::Endpoint(path) => {
            let rest = path.strip_prefix('/').unwrap_or(path);
            joined.set_path(&format!("{base_path}/{rest}"));
        }
        // The sub-path as the router decoded it: `set_path` escapes what a
        // path cannot hold (`?`, `#`, a space), so it never becomes a query,
        // a fragment or an authority.
        Suffix::Sub(sub) => joined.set_path(&format!("{base_path}/{sub}")),
    }
    if joined.scheme() != base.scheme()
        || joined.host() != base.host()
        || joined.port_or_known_default() != base.port_or_known_default()
        || joined.username() != base.username()
        || joined.password() != base.password()
    {
        return Err(refused(REASON_ORIGIN));
    }
    crate::services::outbound_policy::check_mcp_server_url(joined.as_str())?;
    Ok(joined)
}

enum Suffix<'a> {
    Endpoint(&'a str),
    Sub(&'a str),
}

/// The host a refusal names (never the whole URL, which may carry a
/// credential).
fn host_of(url: &str) -> String {
    reqwest::Url::parse(url.trim())
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| "the MCP server".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The paths the review (R2-rv1-1) and its probes used to move a request
    /// to another host, and their spellings.
    const HOSTILE_PATHS: &[&str] = &[
        "@127.0.0.1/",
        "@127.0.0.1:9200/_cat",
        "@169.254.169.254/latest",
        "@169.254.169.254/latest/meta-data/",
        "@[::1]/",
        "%40127.0.0.1/",
        "%40169.254.169.254/latest",
        "\\@127.0.0.1/",
        "\\\\@127.0.0.1/",
        "/..;@127.0.0.1/",
        "/..;/@169.254.169.254/",
        "//127.0.0.1/",
        "//169.254.169.254/latest",
        "/\\169.254.169.254/",
        "\\169.254.169.254/",
        ":@127.0.0.1/",
        "user:pw@127.0.0.1/",
        "?@127.0.0.1/",
        "#@127.0.0.1/",
        "/mcp?x=@127.0.0.1",
        "/mcp#@127.0.0.1",
        "/mcp/../../admin",
        "/mcp/%2e%2e/admin",
        "/%2e%2e/admin",
        "/.well-known/oauth-protected-resource",
        "/mcp%2f..%2fadmin",
        "/mcp%5cadmin",
        "/mcp%3fq",
        "/mcp%23f",
        "/mcp%25252e%25252e",
        "/mcp%09",
        "/mcp\t",
        "/\t../admin",
        "/mcp\n",
        "/mcp\r\n@127.0.0.1",
        "/mcp ",
        "/mcp%zz",
        "/mcp%4",
        "/mcp/[::1]",
        "/mcp//x",
        "//",
        "///",
    ];

    #[test]
    fn a_hostile_endpoint_path_is_refused() {
        for path in HOSTILE_PATHS {
            assert!(check_endpoint_path(path).is_err(), "{path:?}");
            let err = target("http://a.example", Some(path), None).unwrap_err();
            assert_eq!(err.reason, REASON_PATH, "{path:?}");
            assert_eq!(err.host, "a.example", "{path:?}");
        }
    }

    /// Whatever the path, the joined URL keeps the base's host: the
    /// concatenation `base + path` never decides the destination.
    #[test]
    fn the_joined_url_keeps_the_base_origin_whatever_the_path() {
        for path in HOSTILE_PATHS {
            for sub in [None, Some(*path)] {
                if let Ok(url) = target("https://a.example:8443/srv", Some(path), sub) {
                    assert_eq!(url.host_str(), Some("a.example"), "{path:?}");
                    assert_eq!(url.port(), Some(8443), "{path:?}");
                    assert_eq!(url.scheme(), "https", "{path:?}");
                    assert_eq!(url.username(), "", "{path:?}");
                }
            }
        }
    }

    #[test]
    fn a_plain_endpoint_path_is_joined_with_one_slash() {
        for (base, path, want) in [
            ("http://x:8080", None, "http://x:8080/"),
            ("http://x:8080", Some(""), "http://x:8080/"),
            ("http://x:8080/", Some(""), "http://x:8080/"),
            ("http://x:8080", Some("/"), "http://x:8080/"),
            ("http://x:8080", Some("/mcp"), "http://x:8080/mcp"),
            ("http://x:8080/", Some("/mcp"), "http://x:8080/mcp"),
            ("http://x:8080", Some("mcp"), "http://x:8080/mcp"),
            (
                "http://x:8080/api/",
                Some("/mcp/"),
                "http://x:8080/api/mcp/",
            ),
            (
                "http://x:8080/api",
                Some("/v1/mcp"),
                "http://x:8080/api/v1/mcp",
            ),
            ("http://x/api?key=1", Some("/mcp"), "http://x/api/mcp?key=1"),
            ("http://x", Some("/a:b;c=d/e~f"), "http://x/a:b;c=d/e~f"),
            ("http://x", Some("/caf%C3%BC"), "http://x/caf%C3%BC"),
            ("http://x", Some("/report.v1"), "http://x/report.v1"),
            ("https://a.example", Some("/mcp"), "https://a.example/mcp"),
        ] {
            let url = target(base, path, None).unwrap_or_else(|e| panic!("{base} {path:?}: {e}"));
            assert_eq!(url.as_str(), want, "{base} + {path:?}");
        }
    }

    #[test]
    fn a_sub_path_replaces_the_endpoint_path_and_stays_a_path() {
        for (sub, want) in [
            ("foo", "http://x/api/foo"),
            ("foo/bar", "http://x/api/foo/bar"),
            ("@127.0.0.1/", "http://x/api/@127.0.0.1/"),
            ("a?b#c", "http://x/api/a%3Fb%23c"),
            ("a b", "http://x/api/a%20b"),
        ] {
            let url = target("http://x/api/", Some("/mcp"), Some(sub)).unwrap();
            assert_eq!(url.as_str(), want, "{sub:?}");
            assert_eq!(url.host_str(), Some("x"));
        }
        for sub in ["..", "a/../b", "\t../admin", "%2e%2e", "a%00b"] {
            let err = target("http://x/api", Some("/mcp"), Some(sub)).unwrap_err();
            assert_eq!(err.reason, REASON_SUB_PATH, "{sub:?}");
        }
    }

    /// The joined URL is what the policy judges: a base whose host the
    /// policy refuses is refused whatever the path, and a refusal names the
    /// host only.
    #[test]
    fn the_policy_judges_the_joined_url() {
        let err = target("http://169.254.169.254", Some("/mcp"), None).unwrap_err();
        assert!(err.reason.contains("link-local"), "{err}");
        let err = target("http://user:secret@10.0.0.5/", Some("/mcp"), None).unwrap_err();
        assert!(!err.to_string().contains("secret"), "{err}");
        for base in ["ftp://a.example", "not a url", "http://", "file:///etc"] {
            let err = target(base, Some("/mcp"), None).unwrap_err();
            assert_eq!(err.reason, REASON_BASE, "{base}");
        }
        // Built-in system servers are served in-process and never fetched.
        assert!(target("http://system/agent-skills", Some("/mcp"), None).is_ok());
    }
}
