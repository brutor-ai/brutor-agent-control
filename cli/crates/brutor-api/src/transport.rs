// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The seam between the generated client and the network.

use std::future::Future;

use crate::request::Request;
use crate::response::Response;

/// Why a request got no answer: the transport's own error.
pub type TransportError = Box<dyn std::error::Error + Send + Sync>;

/// Sends a [`Request`] and answers the server's [`Response`], whatever its
/// status: deciding success and refusal is the generated function's job.
/// The CLI implements it over HTTP; tests implement it in memory.
///
/// A transport that retries does so inside `send`: [`Request`] is `Clone`,
/// [`Request::operation`] says whether the operation may be repeated
/// ([`crate::Operation::is_idempotent`]), and the answer it returns is the
/// last one, with the headers a caller needs kept in [`Response::headers`]
/// (`Retry-After` for the wait, `X-Request-ID` for the error document). A
/// transport that logs requests has the method, path and headers on the
/// request.
pub trait Transport: Send + Sync {
    /// Sends `request`.
    fn send(
        &self,
        request: Request,
    ) -> impl Future<Output = Result<Response, TransportError>> + Send;
}
