// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! What the generator knows about each bound operation, kept beside the
//! function so that a caller can reason about it without the document: the
//! method and path template, the success statuses, the refusal statuses the
//! document declares, and the declared pagination.

use std::fmt;

/// The HTTP method of an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Method {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

impl Method {
    /// The method as HTTP writes it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Post => "POST",
            Method::Put => "PUT",
            Method::Patch => "PATCH",
            Method::Delete => "DELETE",
        }
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The pagination a list operation declares (`x-brutor-pagination` in the
/// document).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Pagination {
    /// A collection with a size: the query parameters `limit` (1 to
    /// `limit_max`) and `offset`; the answer carries `total`, `limit`,
    /// `offset` and the page under the member `items`. The next page is at
    /// `offset + limit` while that is below `total`.
    Offset {
        /// The largest `limit` the server accepts.
        limit_max: u64,
        /// The member of the answer that holds the page (an array or a map).
        items: &'static str,
    },
    /// A stream that grows while it is read: the query parameters `limit`
    /// (1 to `limit_max`) and `cursor`; the answer carries the page under
    /// `items` and, under `next`, the value of `cursor` for the next page
    /// (null: the stream holds nothing more for now). There is no total.
    Cursor {
        /// The largest `limit` the server accepts.
        limit_max: u64,
        /// The member of the answer that holds the page.
        items: &'static str,
        /// The query parameter that asks for the page after a cursor.
        cursor: &'static str,
        /// The member of the answer that holds the next cursor.
        next: &'static str,
    },
}

impl Pagination {
    /// The largest `limit` the server accepts.
    pub const fn limit_max(&self) -> u64 {
        match self {
            Pagination::Offset { limit_max, .. } | Pagination::Cursor { limit_max, .. } => {
                *limit_max
            }
        }
    }

    /// The member of the answer that holds the page.
    pub const fn items(&self) -> &'static str {
        match self {
            Pagination::Offset { items, .. } | Pagination::Cursor { items, .. } => items,
        }
    }
}

/// One bound operation of a document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Operation {
    /// The method.
    pub method: Method,
    /// The path template, as the document writes it (`/v1/admin/runs/{run_id}`).
    pub path: &'static str,
    /// The statuses the document declares as success, ascending.
    pub success: &'static [u16],
    /// The statuses the document declares as refusals (4xx and 5xx), ascending.
    pub refusals: &'static [u16],
    /// The declared pagination of a list operation.
    pub pagination: Option<Pagination>,
    /// Whether the document marks the operation safe to repeat
    /// (`x-brutor-idempotent: true`). A `GET` is safe to repeat whether marked
    /// or not; a retrying transport asks `brutor_cli::retry::Idempotency::of`
    /// with the method and this flag.
    pub marked_idempotent: bool,
}

impl Operation {
    /// Whether the operation may be sent twice: a `GET`, or marked so.
    pub fn is_idempotent(&self) -> bool {
        self.method == Method::Get || self.marked_idempotent
    }

    /// Whether the document declares `status` a success of this operation.
    pub fn is_success(&self, status: u16) -> bool {
        self.success.contains(&status)
    }

    /// Whether the document declares `status` a refusal of this operation.
    pub fn documents_refusal(&self, status: u16) -> bool {
        self.refusals.contains(&status)
    }
}

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.method, self.path)
    }
}
