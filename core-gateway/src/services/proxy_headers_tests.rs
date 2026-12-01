// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

use super::*;

const SURFACES: [Surface; 3] = [Surface::Mcp, Surface::HttpApi, Surface::A2a];

fn map(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
        h.append(
            HeaderName::from_bytes(k.as_bytes()).unwrap(),
            HeaderValue::from_str(v).unwrap(),
        );
    }
    h
}

/// Headers that never reach an upstream from a caller, on any surface.
const NEVER: &[&str] = &[
    "cookie",
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "x-gateway-authorization",
    "x-csrf-token",
    "x-xsrf-token",
    "x-tenant-id",
    "x-resource-group",
    "x-approval-token",
    "x-brutor-capability",
    "x-brutor-vmcp-delegation",
    "x-brutor-delegation-root",
    "x-brutor-delegation-sig",
    "x-brutor-run-id",
    "x-brutor-outcome-id",
    "x-client-cert",
    "ssl-client-cert",
    "host",
    "origin",
    "referer",
    "sec-fetch-site",
    "sec-ch-ua",
    "baggage",
    "user-agent",
    "content-length",
    "transfer-encoding",
    "connection",
    "te",
    "upgrade",
    "mcp-method",
    "mcp-name",
    "x-unknown-future-header",
];

#[test]
fn no_list_names_a_credential_or_a_forwarding_header() {
    for list in [MCP_REQUEST, HTTP_API_REQUEST, A2A_REQUEST] {
        for (name, _) in list {
            assert!(!NEVER.contains(name), "{name} is allowed upstream");
            assert!(
                !name.starts_with("x-brutor")
                    && !name.starts_with("x-forwarded")
                    && !name.starts_with("sec-")
                    && !name.contains("auth")
                    && !name.contains("cookie")
                    && !name.contains("csrf")
                    && !name.contains("token")
                    && !name.contains("key")
                    || *name == "idempotency-key",
                "{name}"
            );
            // A lower-case name, so `from_static` cannot panic.
            assert_eq!(*name, name.to_ascii_lowercase());
        }
    }
}

#[test]
fn a_caller_header_off_the_list_never_crosses_whatever_its_case() {
    for surface in SURFACES {
        for name in NEVER {
            for spelled in [
                name.to_string(),
                name.to_ascii_uppercase(),
                name.chars()
                    .enumerate()
                    .map(|(i, c)| {
                        if i % 2 == 0 {
                            c.to_ascii_uppercase()
                        } else {
                            c
                        }
                    })
                    .collect::<String>(),
            ] {
                let h = map(&[(&spelled, "v"), (&spelled, "w")]);
                let out = caller_headers_for_upstream(surface, &h);
                assert!(out.is_empty(), "{surface:?} forwarded {spelled}");
            }
        }
    }
}

/// The headers a proxy sets to say who the caller is (the trusted-proxies
/// module owns their names) never cross from a caller, on any surface.
#[test]
fn no_forwarded_header_crosses() {
    for surface in SURFACES {
        for name in crate::services::trusted_proxies::FORWARDED_HEADERS {
            let h = map(&[(name, "203.0.113.9"), (&name.to_ascii_uppercase(), "x")]);
            assert!(
                caller_headers_for_upstream(surface, &h).is_empty(),
                "{surface:?} forwarded {name}"
            );
            for (allowed, _) in request_list(surface) {
                assert_ne!(allowed, name);
            }
        }
    }
}

#[test]
fn a_session_cookie_never_crosses() {
    let h = map(&[
        ("Cookie", "__Host-session=jwt"),
        ("COOKIE", "a=b"),
        ("X-CSRF-Token", "c"),
        ("Authorization", "Bearer sk_brutor_api_x"),
        ("content-type", "application/json"),
    ]);
    for surface in SURFACES {
        let out = caller_headers_for_upstream(surface, &h);
        assert!(out.get("cookie").is_none());
        assert!(out.get("x-csrf-token").is_none());
        assert!(out.get("authorization").is_none());
    }
}

#[test]
fn a_repeated_single_valued_header_crosses_once_with_the_first_value() {
    let h = map(&[
        ("mcp-session-id", "first"),
        ("Mcp-Session-Id", "second"),
        ("traceparent", "t1"),
        ("traceparent", "t2"),
        ("content-type", "application/json"),
        ("content-type", "text/html"),
    ]);
    let out = caller_headers_for_upstream(Surface::Mcp, &h);
    let all = |n: &str| out.get_all(n).iter().collect::<Vec<_>>();
    assert_eq!(all("mcp-session-id"), vec!["first"]);
    assert_eq!(all("traceparent"), vec!["t1"]);
    assert_eq!(all("content-type"), vec!["application/json"]);
}

#[test]
fn a_repeated_list_header_crosses_in_order() {
    let h = map(&[("tracestate", "a=1"), ("Tracestate", "b=2")]);
    for surface in SURFACES {
        let out = caller_headers_for_upstream(surface, &h);
        assert_eq!(
            out.get_all("tracestate").iter().collect::<Vec<_>>(),
            vec!["a=1", "b=2"]
        );
    }
}

#[test]
fn each_surface_forwards_its_own_list() {
    let h = map(&[
        ("content-type", "application/json"),
        ("mcp-session-id", "s"),
        ("if-none-match", "\"e\""),
        ("accept-language", "en"),
        ("traceparent", "t"),
    ]);
    let names = |s| {
        let mut v: Vec<String> = caller_headers_for_upstream(s, &h)
            .keys()
            .map(|k| k.as_str().to_string())
            .collect();
        v.sort();
        v
    };
    assert_eq!(
        names(Surface::Mcp),
        ["content-type", "mcp-session-id", "traceparent"]
    );
    assert_eq!(
        names(Surface::HttpApi),
        [
            "accept-language",
            "content-type",
            "if-none-match",
            "mcp-session-id",
            "traceparent"
        ]
    );
    assert_eq!(names(Surface::A2a), ["accept-language", "traceparent"]);
}

#[test]
fn an_upstream_never_sets_a_cookie_or_origin_state() {
    let up = map(&[
        ("set-cookie", "__Host-session=attacker; Path=/"),
        ("Set-Cookie", "b=2"),
        ("set-cookie2", "c=3"),
        ("clear-site-data", "\"cookies\""),
        ("alt-svc", "h3=\":443\""),
        ("strict-transport-security", "max-age=0"),
        ("www-authenticate", "Bearer"),
        ("location", "https://evil.example/"),
        ("refresh", "0"),
        ("link", "<x>; rel=preload"),
        ("report-to", "{}"),
        ("nel", "{}"),
        ("access-control-allow-origin", "*"),
        ("access-control-allow-credentials", "true"),
        ("content-security-policy", "default-src *"),
        ("x-content-type-options", "sniff"),
        ("x-correlation-id", "forged"),
        ("brutor-run-policy-warning", "forged"),
        ("x-brutor-run-id", "forged"),
        ("x-brutor-outcome-id", "forged"),
        ("content-type", "application/json"),
        ("mcp-session-id", "s"),
        ("cache-control", "no-store"),
    ]);
    for surface in SURFACES {
        let out = relay_response_headers(surface, &up);
        let mut names: Vec<&str> = out.keys().map(|k| k.as_str()).collect();
        names.sort();
        assert_eq!(
            names,
            [
                "cache-control",
                "content-security-policy",
                "content-type",
                "mcp-session-id",
                "x-content-type-options"
            ],
            "{surface:?}"
        );
        assert_eq!(out["x-content-type-options"], "nosniff");
        assert_eq!(out["content-security-policy"], RELAYED_CSP);
        assert_eq!(out.get_all("content-security-policy").iter().count(), 1);
    }
}

#[test]
fn only_a_content_type_the_surface_serves_is_relayed() {
    for (ct, relayed) in [
        ("application/json", true),
        ("Application/JSON; charset=utf-8", true),
        ("application/problem+json", true),
        ("text/event-stream", true),
        ("TEXT/EVENT-STREAM;charset=utf-8", true),
        ("text/html", false),
        ("text/html; x=text/event-stream", false),
        ("application/xhtml+xml", false),
        ("image/svg+xml", false),
        ("application/xml", false),
        ("text/javascript", false),
        ("application/json-but-not", false),
        ("json", false),
        ("", false),
        ("application/json/x", false),
    ] {
        let up = map(&[("content-type", ct)]);
        let out = relayed_content_type(&up);
        if relayed {
            assert_eq!(out, ct, "{ct}");
        } else {
            assert_eq!(out, INERT_CONTENT_TYPE, "{ct}");
        }
    }
    assert_eq!(relayed_content_type(&HeaderMap::new()), INERT_CONTENT_TYPE);
}

#[test]
fn an_event_stream_is_its_media_type_not_a_substring() {
    assert!(is_event_stream(&map(&[(
        "content-type",
        "text/event-stream; charset=utf-8"
    )])));
    assert!(!is_event_stream(&map(&[(
        "content-type",
        "text/html; x=text/event-stream"
    )])));
    assert!(!is_event_stream(&HeaderMap::new()));
}

#[test]
fn the_http_api_surface_also_relays_range_answers() {
    let up = map(&[("content-range", "bytes 0-1/2"), ("accept-ranges", "bytes")]);
    assert!(
        relay_response_headers(Surface::Mcp, &up)
            .get("content-range")
            .is_none()
    );
    let out = relay_response_headers(Surface::HttpApi, &up);
    assert_eq!(out["content-range"], "bytes 0-1/2");
    assert_eq!(out["accept-ranges"], "bytes");
}
