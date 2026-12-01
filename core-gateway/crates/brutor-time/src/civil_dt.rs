// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A civil date-time (a `timestamp without time zone` column), written as
//! it always has been.

use core::fmt as core_fmt;

use jiff::civil;

use crate::UtcDateTime;
use crate::fmt;

/// A date and time of day without a time zone.
///
/// Its `Display` is `2024-01-02 03:04:05.120`, its `Debug` and its serde
/// form `2024-01-02T03:04:05.120` (the AutoSi fraction).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CivilDateTime(civil::DateTime);

impl CivilDateTime {
    /// From a jiff civil date-time.
    pub const fn from_jiff(dt: civil::DateTime) -> Self {
        Self(dt)
    }

    /// The jiff civil date-time.
    pub const fn to_jiff(self) -> civil::DateTime {
        self.0
    }

    /// The instant this names in UTC. A time beyond the instants there are
    /// (the last hours of 9999-12-31, the first of -9999-01-01) is the
    /// nearest one.
    pub fn and_utc(self) -> UtcDateTime {
        UtcDateTime::from_naive(self.0).unwrap_or(if self.0.year() > 0 {
            UtcDateTime::MAX
        } else {
            UtcDateTime::MIN
        })
    }
}

impl From<civil::DateTime> for CivilDateTime {
    fn from(dt: civil::DateTime) -> Self {
        Self(dt)
    }
}

impl From<CivilDateTime> for civil::DateTime {
    fn from(dt: CivilDateTime) -> Self {
        dt.0
    }
}

impl core_fmt::Display for CivilDateTime {
    fn fmt(&self, f: &mut core_fmt::Formatter<'_>) -> core_fmt::Result {
        fmt::write_datetime(f, self.0, ' ')
    }
}

impl core_fmt::Debug for CivilDateTime {
    fn fmt(&self, f: &mut core_fmt::Formatter<'_>) -> core_fmt::Result {
        fmt::write_datetime(f, self.0, 'T')
    }
}

impl serde::Serialize for CivilDateTime {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&format_args!("{self:?}"))
    }
}
