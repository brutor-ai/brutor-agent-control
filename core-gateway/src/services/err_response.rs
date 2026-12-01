// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # A response that is a function's refusal
//!
//! An axum [`Response`] is 128 bytes, so a `Result<T, Response>` is large on
//! its `Err` side at every return and `?` (`clippy::result_large_err`).
//! [`ErrResponse`] is the response behind a `Box`: the error type of every
//! helper that answers the request itself when it refuses. It converts from
//! and into a [`Response`] without changing a byte of it (status, headers and
//! body are the response's own), so what a client receives is unchanged.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

/// The response a refusing helper answers the request with, boxed so the
/// `Result` that carries it stays small.
#[derive(Debug)]
pub struct ErrResponse(Box<Response>);

impl ErrResponse {
    /// The response itself.
    pub fn into_response(self) -> Response {
        *self.0
    }

    /// The status of the response.
    pub fn status(&self) -> StatusCode {
        self.0.status()
    }
}

impl From<Response> for ErrResponse {
    fn from(response: Response) -> Self {
        Self(Box::new(response))
    }
}

impl From<ErrResponse> for Response {
    fn from(refusal: ErrResponse) -> Self {
        *refusal.0
    }
}

impl IntoResponse for ErrResponse {
    fn into_response(self) -> Response {
        *self.0
    }
}

impl std::ops::Deref for ErrResponse {
    type Target = Response;

    fn deref(&self) -> &Response {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::header;

    #[test]
    fn the_response_is_unchanged_by_the_box() {
        let response = (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, "7")],
            "slow down",
        )
            .into_response();
        let boxed = ErrResponse::from(response);
        assert_eq!(boxed.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(boxed.headers().get(header::RETRY_AFTER).unwrap(), "7");
        let back: Response = boxed.into();
        assert_eq!(back.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[test]
    fn the_error_is_small() {
        assert!(std::mem::size_of::<ErrResponse>() <= 8);
        assert!(std::mem::size_of::<Result<(), ErrResponse>>() <= 16);
    }
}
