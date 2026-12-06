// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! What a generated function answers instead of its success.

use crate::operation::Operation;
use crate::transport::TransportError;

/// Why a call did not produce its typed answer.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An argument could not be put on the wire (a path parameter that is
    /// empty, `.` or `..`, a query value that is not a scalar, a body that
    /// does not serialize).
    #[error("{operation}: cannot encode the request: {message}")]
    Encode {
        operation: &'static Operation,
        message: String,
    },
    /// The transport got no answer.
    #[error("{operation}: no answer: {source}")]
    Transport {
        operation: &'static Operation,
        #[source]
        source: TransportError,
    },
    /// The server answered a status the operation does not declare as
    /// success.
    #[error("{}: refused with status {}", .0.operation, .0.status)]
    Refused(Refusal),
    /// The server answered a success the declared type does not decode.
    #[error("{operation}: the answer (status {status}) does not decode: {message}")]
    Decode {
        operation: &'static Operation,
        status: u16,
        message: String,
    },
}

/// A non-success answer, kept whole for the caller to map to its own
/// refusal codes and exit codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// The operation called.
    pub operation: &'static Operation,
    /// The status.
    pub status: u16,
    /// Whether the document declares this status for the operation (an
    /// undeclared 404 or 405 is how an older server lacks an operation).
    pub documented: bool,
    /// The `Content-Type`, when sent.
    pub content_type: Option<String>,
    /// The headers the transport kept (`Retry-After`, `X-Request-ID`, ...).
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}

impl Refusal {
    /// The first value of header `name` (any case).
    pub fn header(&self, name: &str) -> Option<&str> {
        crate::response::header(&self.headers, name)
    }

    /// The `X-Request-ID` the server answered with.
    pub fn request_id(&self) -> Option<&str> {
        self.header("x-request-id")
    }

    /// The body as JSON, when it is JSON.
    pub fn json(&self) -> Option<serde_json::Value> {
        serde_json::from_slice(&self.body).ok()
    }
}
