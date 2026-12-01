// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The window a list route serves, read from its query and refused when it
//! is out of range, never clamped: a clamped size or page answers a window
//! the caller did not ask for and says nothing (a page size of 500 served as
//! 200 reads as "200 rows is everything"). The refusal is a 400 whose code
//! says which value is wrong and whose sentence names its bound.
//!
//! Two shapes: a numbered page (`page` from 1, `page_size`), and a row
//! window (`limit`, `offset`). A route takes one of them; a route that takes
//! both refuses a query that mixes them ([`MIXED_PAGING`]).

use axum::http::StatusCode;
use axum::response::Response;

use crate::routes::request::coded_refusal;

/// The refusal code of a `page` that is not a page of the list.
pub const INVALID_PAGE: &str = "invalid_page";
/// The refusal code of a `page_size` outside its range.
pub const INVALID_PAGE_SIZE: &str = "invalid_page_size";
/// The refusal code of a `limit` outside its range.
pub const INVALID_LIMIT: &str = "invalid_limit";
/// The refusal code of a negative `offset`.
pub const INVALID_OFFSET: &str = "invalid_offset";
/// The refusal code of a query that gives a numbered page and a row window.
pub const MIXED_PAGING: &str = "mixed_paging";

/// Why a window is refused: the `code` and the sentence that names the bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowRefusal {
    pub code: &'static str,
    pub message: String,
}

impl WindowRefusal {
    fn new(code: &'static str, message: String) -> Self {
        Self { code, message }
    }

    /// The refusal as the person-serving routes answer one:
    /// 400 `{"error": "<sentence>", "code": "<code>"}`.
    pub fn response(&self) -> Response {
        coded_refusal(StatusCode::BAD_REQUEST, self.code, &self.message)
    }
}

/// A numbered page: page `page` (from 1) of `page_size` rows, which starts
/// `offset` rows into the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NumberedPage {
    pub page: i64,
    pub page_size: i64,
    pub offset: i64,
}

/// The numbered page `page` and `page_size` ask for (absent: page 1, and
/// `default_size` rows). `page_size` must be 1 to `max_size`; `page` must be
/// 1 or more, and no further than the last page whose offset is a number.
pub fn numbered_page(
    page: Option<i64>,
    page_size: Option<i64>,
    default_size: i64,
    max_size: i64,
) -> Result<NumberedPage, WindowRefusal> {
    let page_size = page_size.unwrap_or(default_size);
    if !(1..=max_size).contains(&page_size) {
        return Err(WindowRefusal::new(
            INVALID_PAGE_SIZE,
            format!("page_size must be 1 to {max_size}"),
        ));
    }
    let page = page.unwrap_or(1);
    let last = i64::MAX / page_size;
    if !(1..=last).contains(&page) {
        return Err(WindowRefusal::new(
            INVALID_PAGE,
            format!("page must be 1 to {last}"),
        ));
    }
    Ok(NumberedPage {
        page,
        page_size,
        offset: (page - 1) * page_size,
    })
}

/// The row window `limit` and `offset` ask for (absent: `default_limit`
/// rows from the start). `limit` must be 1 to `max_limit`; `offset` 0 or
/// more.
pub fn row_window(
    limit: Option<i64>,
    offset: Option<i64>,
    default_limit: i64,
    max_limit: i64,
) -> Result<(i64, i64), WindowRefusal> {
    let limit = limit.unwrap_or(default_limit);
    if !(1..=max_limit).contains(&limit) {
        return Err(WindowRefusal::new(
            INVALID_LIMIT,
            format!("limit must be 1 to {max_limit}"),
        ));
    }
    let offset = offset.unwrap_or(0);
    if offset < 0 {
        return Err(WindowRefusal::new(
            INVALID_OFFSET,
            "offset must be 0 or more".to_string(),
        ));
    }
    Ok((limit, offset))
}

/// The window of a route that takes either shape: a numbered page when the
/// query gives `page` or `page_size`, else a row window. A query that gives
/// one of each is refused: which of them it meant is not for the route to
/// guess. Answers `(limit, offset)` and the page, when the query asked for
/// one.
pub fn either_window(
    page: Option<i64>,
    page_size: Option<i64>,
    limit: Option<i64>,
    offset: Option<i64>,
    default_size: i64,
    max_size: i64,
) -> Result<(i64, i64, Option<i64>), WindowRefusal> {
    let numbered = page.is_some() || page_size.is_some();
    if numbered && (limit.is_some() || offset.is_some()) {
        return Err(WindowRefusal::new(
            MIXED_PAGING,
            "give page and page_size, or limit and offset, not both".to_string(),
        ));
    }
    if numbered {
        let p = numbered_page(page, page_size, default_size, max_size)?;
        Ok((p.page_size, p.offset, Some(p.page)))
    } else {
        let (limit, offset) = row_window(limit, offset, default_size, max_size)?;
        Ok((limit, offset, None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_numbered_page_in_range_is_served_as_asked() {
        assert_eq!(
            numbered_page(None, None, 50, 200),
            Ok(NumberedPage {
                page: 1,
                page_size: 50,
                offset: 0
            })
        );
        assert_eq!(
            numbered_page(Some(3), Some(200), 50, 200),
            Ok(NumberedPage {
                page: 3,
                page_size: 200,
                offset: 400
            })
        );
    }

    #[test]
    fn a_numbered_page_out_of_range_is_refused_with_its_bound() {
        for size in [0, -1, 201] {
            let r = numbered_page(None, Some(size), 50, 200).unwrap_err();
            assert_eq!(r.code, INVALID_PAGE_SIZE, "{size}");
            assert!(r.message.contains("200"), "{r:?}");
        }
        for page in [0, -1, i64::MAX] {
            let r = numbered_page(Some(page), Some(50), 50, 200).unwrap_err();
            assert_eq!(r.code, INVALID_PAGE, "{page}");
            assert!(r.message.contains(&(i64::MAX / 50).to_string()), "{r:?}");
        }
    }

    #[test]
    fn a_row_window_out_of_range_is_refused_with_its_bound() {
        assert_eq!(row_window(None, None, 20, 100), Ok((20, 0)));
        assert_eq!(row_window(Some(100), Some(7), 20, 100), Ok((100, 7)));
        for limit in [0, 101] {
            let r = row_window(Some(limit), None, 20, 100).unwrap_err();
            assert_eq!(
                (r.code, r.message.as_str()),
                (INVALID_LIMIT, "limit must be 1 to 100")
            );
        }
        let r = row_window(None, Some(-1), 20, 100).unwrap_err();
        assert_eq!(r.code, INVALID_OFFSET);
    }

    #[test]
    fn a_query_that_mixes_the_shapes_is_refused() {
        for (page, size, limit, offset) in [
            (Some(1), None, Some(5), None),
            (None, Some(5), None, Some(0)),
        ] {
            let r = either_window(page, size, limit, offset, 20, 100).unwrap_err();
            assert_eq!(r.code, MIXED_PAGING);
        }
        assert_eq!(
            either_window(Some(2), Some(10), None, None, 20, 100),
            Ok((10, 10, Some(2)))
        );
        assert_eq!(
            either_window(None, None, Some(20), Some(30), 20, 100),
            Ok((20, 30, None))
        );
    }
}
