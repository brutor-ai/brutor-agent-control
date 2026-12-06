// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! An answer as the transport hands it back, and a download.

/// One answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// The status.
    pub status: u16,
    /// The `Content-Type`, when the server sent one.
    pub content_type: Option<String>,
    /// The headers the transport keeps for the caller (`Retry-After`,
    /// `X-Request-ID`, ...), names as sent.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}

impl Response {
    /// The first value of header `name` (any case).
    pub fn header(&self, name: &str) -> Option<&str> {
        header(&self.headers, name)
    }
}

/// The first value of `name` (any case) in `headers`.
pub(crate) fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// The answer of an operation whose success is a file rather than a JSON
/// document (an archive, a YAML export, a CSV).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Download {
    /// The `Content-Type` the server sent.
    pub content_type: Option<String>,
    /// The headers the transport keeps for the caller, names as sent
    /// (a digest the server states beside the file, for one).
    pub headers: Vec<(String, String)>,
    /// The bytes.
    pub data: Vec<u8>,
}

impl Download {
    /// The first value of header `name` (any case).
    pub fn header(&self, name: &str) -> Option<&str> {
        header(&self.headers, name)
    }
}
