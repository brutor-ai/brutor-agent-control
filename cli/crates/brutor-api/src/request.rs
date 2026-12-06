// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A request as a generated function builds it: the operation, the path
//! with its parameters encoded, the query pairs, the headers the operation
//! declares, the media type it accepts and the body. The transport adds the
//! base URL, credentials and its own headers.

use crate::operation::Operation;

/// One request to send.
#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    /// The operation this request calls.
    pub operation: &'static Operation,
    /// The path with every parameter substituted and percent-encoded.
    pub path: String,
    /// The query pairs in order (an array parameter repeats its name).
    pub query: Vec<(String, String)>,
    /// The header parameters the operation declares.
    pub headers: Vec<(String, String)>,
    /// The media type of the answer the function decodes.
    pub accept: &'static str,
    /// The body.
    pub body: Body,
}

impl Request {
    /// A request for `operation` at `path` (already encoded), without query,
    /// headers or body.
    pub fn new(operation: &'static Operation, path: String, accept: &'static str) -> Self {
        Request {
            operation,
            path,
            query: Vec::new(),
            headers: Vec::new(),
            accept,
            body: Body::Empty,
        }
    }

    /// The method.
    pub fn method(&self) -> &'static str {
        self.operation.method.as_str()
    }

    /// The path and the encoded query, as the request line carries them.
    pub fn path_and_query(&self) -> String {
        if self.query.is_empty() {
            return self.path.clone();
        }
        let mut out = self.path.clone();
        for (index, (name, value)) in self.query.iter().enumerate() {
            out.push(if index == 0 { '?' } else { '&' });
            percent_encode_into(&mut out, name);
            out.push('=');
            percent_encode_into(&mut out, value);
        }
        out
    }
}

/// The body of a request.
#[derive(Debug, Clone, PartialEq)]
pub enum Body {
    /// No body.
    Empty,
    /// `application/json`: the serialized document.
    Json(Vec<u8>),
    /// `application/x-www-form-urlencoded`: the pairs in order.
    Form(Vec<(String, String)>),
    /// `multipart/form-data`: the parts; the transport writes the boundary.
    Multipart(Multipart),
    /// Any other media type: the bytes as given.
    Bytes(Upload),
}

/// A `multipart/form-data` body.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Multipart {
    /// The parts in order.
    pub parts: Vec<Part>,
}

impl Multipart {
    /// An empty body.
    pub fn new() -> Self {
        Multipart::default()
    }

    /// Adds a text field.
    pub fn text(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.parts.push(Part {
            name: name.into(),
            filename: None,
            content_type: None,
            data: value.into().into_bytes(),
        });
        self
    }

    /// Adds a file.
    pub fn file(
        mut self,
        name: impl Into<String>,
        filename: impl Into<String>,
        content_type: impl Into<String>,
        data: Vec<u8>,
    ) -> Self {
        self.parts.push(Part {
            name: name.into(),
            filename: Some(filename.into()),
            content_type: Some(content_type.into()),
            data,
        });
        self
    }
}

/// One part of a multipart body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    /// The field name.
    pub name: String,
    /// The file name, for a file.
    pub filename: Option<String>,
    /// The media type, for a file.
    pub content_type: Option<String>,
    /// The content.
    pub data: Vec<u8>,
}

/// A body of a media type the document names other than JSON, form or
/// multipart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upload {
    /// The media type.
    pub content_type: String,
    /// The bytes.
    pub data: Vec<u8>,
}

/// Percent-encodes everything outside the unreserved set of RFC 3986.
pub(crate) fn percent_encode_into(out: &mut String, value: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
}
