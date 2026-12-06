// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The offset paging of a list answer (the contract the Admin API shares,
//! `x-brutor-pagination` with `"style": "offset"`).
//!
//! A list takes the integer query parameters `limit` (1 to [`PAGE_MAX`],
//! default [`PAGE_MAX`], so a caller that reads one answer keeps the whole
//! list) and `offset` (0 or more), and answers its items in a stable total
//! order beside the integer members `total` (every item that matches, over
//! all pages), `limit` and `offset` (the page served). A client asks for
//! `offset + limit` next while it is below `total`.

use serde::Deserialize;

/// The largest page. The model list and the skill catalog of a tenant fit in
/// one page by a wide margin; the bound keeps one answer small.
pub const PAGE_MAX: i64 = 1000;

/// The paging a list request names.
#[derive(Debug, Clone, Copy, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct OffsetPageQuery {
    /// The most items one page holds (1 to 1000, default 1000).
    #[param(minimum = 1, maximum = 1000, default = 1000)]
    pub limit: Option<i64>,
    /// How many matching items come before the page (0 or more, default 0).
    #[param(minimum = 0, default = 0)]
    pub offset: Option<i64>,
}

/// A page's bounds, validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageBounds {
    pub limit: i64,
    pub offset: i64,
}

/// The message of the 400 a bound outside its range is refused with.
pub const BAD_PAGE: &str = "limit must be 1 to 1000 and offset 0 or more";

impl OffsetPageQuery {
    /// The bounds asked for, or `None` when one is outside its range.
    pub fn bounds(&self) -> Option<PageBounds> {
        bounds(self.limit, self.offset)
    }
}

/// The bounds for the optional `limit` and `offset`, or `None` when one is
/// outside its range.
pub fn bounds(limit: Option<i64>, offset: Option<i64>) -> Option<PageBounds> {
    let limit = limit.unwrap_or(PAGE_MAX);
    let offset = offset.unwrap_or(0);
    ((1..=PAGE_MAX).contains(&limit) && offset >= 0).then_some(PageBounds { limit, offset })
}

impl PageBounds {
    /// The page of `items` (already in their total order).
    pub fn slice<T>(self, items: Vec<T>) -> Vec<T> {
        let skip = usize::try_from(self.offset).unwrap_or(usize::MAX);
        let take = usize::try_from(self.limit).unwrap_or(usize::MAX);
        items.into_iter().skip(skip).take(take).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_hold_the_whole_list() {
        assert_eq!(
            bounds(None, None),
            Some(PageBounds {
                limit: PAGE_MAX,
                offset: 0
            })
        );
    }

    #[test]
    fn out_of_range_is_refused() {
        assert_eq!(bounds(Some(0), None), None);
        assert_eq!(bounds(Some(PAGE_MAX + 1), None), None);
        assert_eq!(bounds(None, Some(-1)), None);
        assert!(bounds(Some(PAGE_MAX), Some(0)).is_some());
        assert!(bounds(Some(1), Some(5000)).is_some());
    }

    #[test]
    fn slice_is_the_window() {
        let b = PageBounds {
            limit: 2,
            offset: 1,
        };
        assert_eq!(b.slice(vec![1, 2, 3, 4]), vec![2, 3]);
        assert!(b.slice(vec![1]).is_empty());
    }
}
