// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Dot-segments in a path the gateway forwards or resolves
//!
//! A URL parser removes the dot-segments `.` and `..` of a path (RFC 3986
//! §5.2.4), and the WHATWG URL parser also reads `%2e` as a dot and `\` as a
//! `/` in an `http` URL. A sub-path the gateway joins to an upstream's URL
//! that holds such a segment would therefore climb out of the server's path
//! on that upstream; a resource path that holds one names a resource other
//! than the one it appears to.
//!
//! The router decodes a path once. An escape it leaves (`%252e` decodes to
//! `%2e`) is decoded again by whatever reads the path next, so a path is
//! judged here in its fully decoded form: decoded until nothing changes. A
//! segment is a dot-segment when it starts with `.` in that form; `.well-known`,
//! `.env` and `..;` are dot-segments alike, and a path that holds one is never
//! forwarded. `/`, `\` and their escapes separate segments.
//!
//! A URL parser also drops ASCII tab, LF and CR wherever they are, and trims
//! C0 controls and spaces at the ends of the URL: `\t..` reaches the upstream
//! as `..`. A dot-segment is judged with them dropped, as the parser will see
//! the path, and a sub-path that holds any C0 control character or DEL, raw
//! or escaped at any depth, is never forwarded ([`is_forwardable_sub_path`]).

/// How many decodings a path may need before it is judged. One is the
/// router's; past a handful, the path is built to defeat a decoder and is
/// held to hold a dot-segment.
const MAX_DECODINGS: usize = 8;

/// `path` decoded until a decoding changes nothing, or `None` when that takes
/// more than [`MAX_DECODINGS`] rounds. An escape that is not two hex digits is
/// kept as it is, as a URL parser keeps it.
fn fully_decoded(path: &str) -> Option<Vec<u8>> {
    let mut current = path.as_bytes().to_vec();
    for _ in 0..MAX_DECODINGS {
        let next = decode_once(&current);
        if next == current {
            return Some(current);
        }
        current = next;
    }
    None
}

fn decode_once(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let (Some(h), Some(l)) = (
                bytes.get(i + 1).copied().and_then(hex),
                bytes.get(i + 2).copied().and_then(hex),
            )
        {
            out.push(h << 4 | l);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

fn hex(b: u8) -> Option<u8> {
    (b as char).to_digit(16).and_then(|d| u8::try_from(d).ok())
}

fn is_separator(b: u8) -> bool {
    b == b'/' || b == b'\\'
}

/// Whether any segment of `path`, fully decoded, starts with `.`: `.`, `..`,
/// `.well-known`, `%2e%2e`, `%252e`, `a%2f..`, `a%5c..` all do. A path that
/// cannot be fully decoded within [`MAX_DECODINGS`] rounds counts as one.
pub fn has_dot_segment(path: &str) -> bool {
    let Some(mut decoded) = fully_decoded(path) else {
        return true;
    };
    decoded.retain(|b| !is_dropped_by_parser(*b));
    decoded
        .split(|b| is_separator(*b))
        .any(|segment| segment.first() == Some(&b'.'))
}

/// A C0 control character or DEL.
fn is_control(b: u8) -> bool {
    b < 0x20 || b == 0x7f
}

/// What a URL parser drops wherever it is (WHATWG: ASCII tab or newline).
fn is_dropped_by_parser(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | b'\r')
}

/// Whether `path` may be joined to an upstream's URL and forwarded: no
/// dot-segment and no control character (raw, or escaped at any depth: a
/// decoding never removes a byte it did not decode, so the fully decoded
/// form holds every control character any round revealed), and decodable
/// within [`MAX_DECODINGS`] rounds.
pub fn is_forwardable_sub_path(path: &str) -> bool {
    match fully_decoded(path) {
        Some(decoded) => !decoded.iter().any(|b| is_control(*b)) && !has_dot_segment(path),
        None => false,
    }
}

/// Whether `id`, fully decoded, is one path segment that is no dot-segment:
/// what a server id in a resource path must be. `..`, `%2e`, `a%2fb` and
/// `a\b` are not.
pub fn is_plain_segment(id: &str) -> bool {
    match fully_decoded(id) {
        Some(decoded) => {
            !decoded.iter().any(|b| is_separator(*b) || is_control(*b))
                && decoded.first() != Some(&b'.')
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_spelling_of_a_dot_segment_is_found() {
        for path in [
            ".",
            "..",
            "./a",
            "a/.",
            "a/./b",
            "a/..",
            "a/../b",
            "a/../../b",
            ".well-known/oauth-protected-resource",
            ".env",
            "api/.git/config",
            "..;/admin",
            "a/..;/b",
            "%2e",
            "%2E",
            "%2e%2e",
            "%2E%2e/b",
            ".%2e/b",
            "%2e./b",
            "a/%2e%2e/b",
            "%252e%252e/b",
            "a/%252E%252E/%252e%252e/b",
            "%25252e%25252e/b",
            "%2525252e/b",
            "a%2f..%2fb",
            "a%2F%2e%2e%2Fb",
            "a%5c..%5cb",
            "a%5C%2e%2e%5Cb",
            "a%252f..%252fb",
            "a\\..\\b",
            "a\\.\\b",
            "%2e%2e/%zz",
            "/..",
            "//..//",
        ] {
            assert!(has_dot_segment(path), "{path:?}");
        }
    }

    #[test]
    fn a_dot_inside_a_segment_is_no_dot_segment() {
        for path in [
            "",
            "/",
            "a",
            "tools/list",
            "files/report.v1.txt",
            "files/report%2ev1.txt",
            "a..b/c",
            "a/b.",
            "a/b..",
            "v1.2/x",
            "%zz/a",
            "%2",
            "%",
            "a%2Fb",
            "a%20b",
            "%252",
        ] {
            assert!(!has_dot_segment(path), "{path:?}");
        }
    }

    /// A URL parser drops tab, LF and CR wherever they are (and trims C0
    /// and space at the ends): `\t..` reaches the upstream as `..`. A
    /// control character, raw or escaped at any depth, is never forwarded,
    /// and a dot-segment is judged as the parser will see it.
    #[test]
    fn a_control_character_is_never_forwarded() {
        for path in [
            "\t../\t../admin",
            "\n.well-known/oauth-protected-resource",
            ".\r./b",
            "%09../%09../admin",
            "%0A.well-known/oauth-protected-resource",
            "%0a.well-known/oauth-protected-resource",
            ".%0d./b",
            "%2509../admin",
            "%25250a..",
            "a%00b",
            "a\u{0}b",
            "a%7Fb",
            "a\u{7f}b",
            "a%1bb",
            "a%1Fb",
            "tools/list\u{c}",
        ] {
            assert!(!is_forwardable_sub_path(path), "{path:?}");
        }
        for path in ["\t../admin", "\r..\\admin", "a/\n../b", "%09..", ".\t."] {
            assert!(
                has_dot_segment(path),
                "{path:?} is a dot-segment once parsed"
            );
        }
        for path in [
            "tools/list",
            "files/report.v1.txt",
            "a%20b",
            "a b",
            "",
            "x/y",
        ] {
            assert!(is_forwardable_sub_path(path), "{path:?}");
        }
        for id in ["srv\t1", "srv%091", "srv%0a", "srv%7f"] {
            assert!(!is_plain_segment(id), "{id:?}");
        }
    }

    #[test]
    fn a_path_built_to_outlast_the_decoder_counts_as_a_dot_segment() {
        // Eight layers of `%25` over `%2e`: the ninth decoding would reveal the dot.
        let mut path = "%2e".to_string();
        for _ in 0..MAX_DECODINGS {
            path = path.replace('%', "%25");
        }
        assert!(has_dot_segment(&path));
        assert!(!is_plain_segment(&path));
        // Within the bound, the same shape is decoded and found.
        let mut within = "%2e".to_string();
        for _ in 0..MAX_DECODINGS - 2 {
            within = within.replace('%', "%25");
        }
        assert!(has_dot_segment(&within));
    }

    #[test]
    fn a_server_id_is_one_plain_segment() {
        for id in ["srv-1", "ms-disc-oauth", "mcp-01KR", "a.b", "a..b", "a%20b"] {
            assert!(is_plain_segment(id), "{id:?}");
        }
        for id in [
            "",
            ".",
            "..",
            ".x",
            "%2e",
            "%2E%2E",
            "%252e%252e",
            "a/b",
            "a\\b",
            "a%2fb",
            "a%5Cb",
            "../srv-1",
            "%2e%2e%2Fsrv-1",
        ] {
            if id.is_empty() {
                // Empty is one segment, and not a dot-segment; `well_formed`
                // refuses it for being empty.
                assert!(is_plain_segment(id));
                continue;
            }
            assert!(!is_plain_segment(id), "{id:?}");
        }
    }
}
