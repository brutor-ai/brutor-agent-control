// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The platform's UTC instant ([`UtcDateTime`]) and civil date-time
//! ([`CivilDateTime`]) on [jiff](https://docs.rs/jiff), writing and reading
//! exactly what every component has always written and read.
//!
//! Why a type of our own and not `jiff::Timestamp` itself: the platform's
//! wire format predates jiff. RFC 3339 strings in JSON, audit hash chains,
//! signed payloads and recorded fixtures carry a fraction of three, six or
//! nine digits ([`SecondsFormat::AutoSi`]: `…:05.120Z`, `…:05.123400Z`),
//! where jiff writes the fewest digits (`…:05.12Z`, `…:05.1234Z`); and the
//! readers accept, and refuse, particular inputs with particular error
//! messages (see [`parse`](crate::UtcDateTime::parse_rfc3339)). One type
//! carries that format everywhere, so no field can drift by being written
//! through jiff's own `Display` or serde; arithmetic, clocks and calendars
//! are jiff's ([`UtcDateTime::to_jiff`], [`SignedDuration`]).
//!
//! Two inputs read differently from before, both pinned by tests:
//! - an instant outside jiff's range (years beyond ±9999, the last hours of
//!   9999-12-31) is out of range, where it used to be accepted;
//! - a leap second (`2016-12-31T23:59:60.5Z`) reads as the instant it has
//!   always been in arithmetic, epoch values and the database, the next
//!   second (`2017-01-01T00:00:00.5Z`), and is written that way.
//!
//! With the `postgres` feature, both types are sqlx values (timestamptz and
//! timestamp) through jiff-sqlx.

mod civil_dt;
mod fmt;
mod parse;
#[cfg(feature = "postgres")]
mod postgres;

use core::fmt as core_fmt;
use core::ops::{Add, AddAssign, Sub, SubAssign};
use core::str::FromStr;
use std::time::SystemTime;

pub use civil_dt::CivilDateTime;
pub use fmt::SecondsFormat;
pub use jiff;
pub use jiff::SignedDuration;
#[cfg(feature = "postgres")]
pub use jiff_sqlx;
pub use parse::{ParseError, ParseErrorKind};

use jiff::Timestamp;
use jiff::civil;
use jiff::tz::Offset;

const NANOS_PER_SEC: i128 = 1_000_000_000;

/// An instant in UTC, with the platform's wire format (see the crate
/// documentation).
///
/// Its `Display` is `2024-01-02 03:04:05.120 UTC`, its `Debug` and its
/// serde form `2024-01-02T03:04:05.120Z`; [`FromStr`] and `Deserialize`
/// take the relaxed RFC 3339 form, [`UtcDateTime::parse_rfc3339`] the strict
/// one.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct UtcDateTime(Timestamp);

impl UtcDateTime {
    /// 1970-01-01T00:00:00Z.
    pub const UNIX_EPOCH: Self = Self(Timestamp::UNIX_EPOCH);
    /// The earliest instant there is (-9999-01-02T01:59:59Z).
    pub const MIN: Self = Self(Timestamp::MIN);
    /// The latest instant there is (9999-12-30T22:00:00.999999999Z).
    pub const MAX: Self = Self(Timestamp::MAX);

    /// The current instant from the system clock.
    pub fn now() -> Self {
        Self(Timestamp::now())
    }

    /// From a jiff timestamp.
    pub const fn from_jiff(t: Timestamp) -> Self {
        Self(t)
    }

    /// The jiff timestamp.
    pub const fn to_jiff(self) -> Timestamp {
        self.0
    }

    /// Seconds and nanoseconds since the Unix epoch (`nanos` below 10⁹, or
    /// up to 2·10⁹ at a minute's 59th second for a leap second, which is the
    /// next second). `None` outside the range.
    pub fn from_unix(secs: i64, nanos: u32) -> Option<Self> {
        let nanos = i128::from(nanos);
        if nanos >= 2 * NANOS_PER_SEC || (nanos >= NANOS_PER_SEC && secs.rem_euclid(60) != 59) {
            return None;
        }
        Self::from_unix_nanos_i128(i128::from(secs) * NANOS_PER_SEC + nanos)
    }

    /// Whole seconds since the Unix epoch; `None` outside the range.
    pub fn from_unix_seconds(secs: i64) -> Option<Self> {
        Timestamp::from_second(secs).ok().map(Self)
    }

    /// Milliseconds since the Unix epoch; `None` outside the range.
    pub fn from_unix_millis(millis: i64) -> Option<Self> {
        Timestamp::from_millisecond(millis).ok().map(Self)
    }

    /// Microseconds since the Unix epoch; `None` outside the range.
    pub fn from_unix_micros(micros: i64) -> Option<Self> {
        Timestamp::from_microsecond(micros).ok().map(Self)
    }

    /// Nanoseconds since the Unix epoch (every `i64` is in range).
    pub fn from_unix_nanos(nanos: i64) -> Self {
        match Self::from_unix_nanos_i128(i128::from(nanos)) {
            Some(t) => t,
            // i64 nanoseconds span 1677–2262, inside jiff's range.
            None => unreachable!("i64 nanoseconds are within range"),
        }
    }

    fn from_unix_nanos_i128(nanos: i128) -> Option<Self> {
        Timestamp::from_nanosecond(nanos).ok().map(Self)
    }

    fn nanos(self) -> i128 {
        self.0.as_nanosecond()
    }

    /// Whole seconds since the Unix epoch, rounded down (an instant half a
    /// second before the epoch is -1).
    pub fn unix_seconds(self) -> i64 {
        // jiff's range in seconds fits an i64.
        self.nanos().div_euclid(NANOS_PER_SEC) as i64
    }

    /// Milliseconds since the Unix epoch, rounded down.
    pub fn unix_millis(self) -> i64 {
        self.nanos().div_euclid(1_000_000) as i64
    }

    /// Microseconds since the Unix epoch, rounded down.
    pub fn unix_micros(self) -> i64 {
        self.nanos().div_euclid(1_000) as i64
    }

    /// Nanoseconds since the Unix epoch; `None` outside 1677–2262.
    pub fn unix_nanos(self) -> Option<i64> {
        i64::try_from(self.nanos()).ok()
    }

    /// The nanoseconds past the second (0–999,999,999).
    pub fn subsec_nanos(self) -> u32 {
        self.nanos().rem_euclid(NANOS_PER_SEC) as u32
    }

    /// The milliseconds past the second (0–999).
    pub fn subsec_millis(self) -> u32 {
        self.subsec_nanos() / 1_000_000
    }

    /// The microseconds past the second (0–999,999).
    pub fn subsec_micros(self) -> u32 {
        self.subsec_nanos() / 1_000
    }

    /// The civil date-time in UTC.
    pub fn naive(self) -> civil::DateTime {
        Offset::UTC.to_datetime(self.0)
    }

    /// The civil date-time in UTC, as a `timestamp` column value.
    pub fn civil(self) -> CivilDateTime {
        CivilDateTime::from_jiff(self.naive())
    }

    /// The civil date in UTC.
    pub fn date(self) -> civil::Date {
        self.naive().date()
    }

    /// The civil time of day in UTC.
    pub fn time(self) -> civil::Time {
        self.naive().time()
    }

    /// The year in UTC.
    pub fn year(self) -> i32 {
        i32::from(self.naive().year())
    }

    /// The month in UTC, 1–12.
    pub fn month(self) -> u32 {
        self.naive().month() as u32
    }

    /// The month in UTC, 0–11.
    pub fn month0(self) -> u32 {
        self.month() - 1
    }

    /// The day of the month in UTC, 1–31.
    pub fn day(self) -> u32 {
        self.naive().day() as u32
    }

    /// The hour in UTC, 0–23.
    pub fn hour(self) -> u32 {
        self.naive().hour() as u32
    }

    /// The minute, 0–59.
    pub fn minute(self) -> u32 {
        self.naive().minute() as u32
    }

    /// The second, 0–59.
    pub fn second(self) -> u32 {
        self.naive().second() as u32
    }

    /// The day of the week in UTC, Monday 0 to Sunday 6.
    pub fn days_from_monday(self) -> u32 {
        self.date().weekday().to_monday_zero_offset() as u32
    }

    /// The day of the week in UTC, Sunday 0 to Saturday 6.
    pub fn days_from_sunday(self) -> u32 {
        self.date().weekday().to_sunday_zero_offset() as u32
    }

    /// Midnight UTC that starts this instant's day.
    pub fn start_of_day(self) -> Self {
        // The midnight of the range's first day precedes its earliest
        // instant: that day starts at MIN.
        Self::from_date(self.date()).unwrap_or(Self::MIN)
    }

    /// Midnight UTC that starts this instant's month.
    pub fn start_of_month(self) -> Self {
        Self::from_date(self.date().first_of_month()).unwrap_or(Self::MIN)
    }

    /// The instant a civil date-time names in UTC; `None` outside the range.
    pub fn from_naive(dt: civil::DateTime) -> Option<Self> {
        Offset::UTC.to_timestamp(dt).ok().map(Self)
    }

    /// The instant a calendar date and time of day name in UTC; `None` for
    /// a date or time that does not exist or is outside the range.
    pub fn from_ymd_hms(
        year: i32,
        month: u32,
        day: u32,
        hour: u32,
        minute: u32,
        second: u32,
    ) -> Option<Self> {
        let d = civil::Date::new(
            i16::try_from(year).ok()?,
            i8::try_from(month).ok()?,
            i8::try_from(day).ok()?,
        )
        .ok()?;
        let t = civil::Time::new(
            i8::try_from(hour).ok()?,
            i8::try_from(minute).ok()?,
            i8::try_from(second).ok()?,
            0,
        )
        .ok()?;
        Self::from_naive(d.to_datetime(t))
    }

    /// The instant at midnight UTC that starts a civil date; `None` outside
    /// the range.
    pub fn from_date(d: civil::Date) -> Option<Self> {
        Self::from_naive(d.to_datetime(civil::Time::midnight()))
    }

    /// `self + d`, or `None` outside the range.
    pub fn checked_add(self, d: SignedDuration) -> Option<Self> {
        self.0.checked_add(d).ok().map(Self)
    }

    /// `self - d`, or `None` outside the range.
    pub fn checked_sub(self, d: SignedDuration) -> Option<Self> {
        self.0.checked_sub(d).ok().map(Self)
    }

    /// `self - earlier` (negative when `earlier` is later).
    pub fn duration_since(self, earlier: Self) -> SignedDuration {
        self.0.duration_since(earlier.0)
    }

    /// RFC 3339 with `+00:00` and the AutoSi fraction:
    /// `2024-01-02T03:04:05.120+00:00`.
    pub fn to_rfc3339(self) -> String {
        self.to_rfc3339_opts(SecondsFormat::AutoSi, false)
    }

    /// RFC 3339 with the fraction `form` asks for, and `Z` (`use_z`) or
    /// `+00:00`.
    pub fn to_rfc3339_opts(self, form: SecondsFormat, use_z: bool) -> String {
        let mut s = String::with_capacity(32);
        let dt = self.naive();
        let _ = fmt::write_date(&mut s, dt.date());
        s.push('T');
        let _ = fmt::write_time(&mut s, dt.time(), form);
        s.push_str(if use_z { "Z" } else { "+00:00" });
        s
    }

    /// strftime-style formatting in UTC (jiff's specifiers; `%Y`, `%m`,
    /// `%d`, `%H`, `%M`, `%S`, `%.6f` and literals write what they always
    /// have, pinned by tests). A format jiff cannot write fails the
    /// `Display`, which panics in `to_string` (as before).
    pub fn format<'f>(&self, f: &'f str) -> jiff::fmt::strtime::Display<'f> {
        self.0.strftime(f)
    }

    /// RFC 3339, strictly: `YYYY-MM-DD`, `T`, `t` or a space,
    /// `HH:MM:SS[.fraction]`, then `Z`, `z` or `±HH:MM`.
    pub fn parse_rfc3339(s: &str) -> Result<Self, ParseError> {
        parse::parse_rfc3339(s).map(|(t, _)| Self(t))
    }

    /// [`UtcDateTime::parse_rfc3339`], with the offset the string was
    /// written at (`Z` and `-00:00` are UTC).
    pub fn parse_rfc3339_with_offset(s: &str) -> Result<(Self, Offset), ParseError> {
        let (t, offset) = parse::parse_rfc3339(s)?;
        // Below 24 hours, so within jiff's offset range.
        let offset = Offset::from_seconds(offset).map_err(|_| ParseError::out_of_range())?;
        Ok((Self(t), offset))
    }
}

impl From<Timestamp> for UtcDateTime {
    fn from(t: Timestamp) -> Self {
        Self(t)
    }
}

impl From<UtcDateTime> for Timestamp {
    fn from(t: UtcDateTime) -> Self {
        t.0
    }
}

impl TryFrom<SystemTime> for UtcDateTime {
    type Error = jiff::Error;

    fn try_from(t: SystemTime) -> Result<Self, Self::Error> {
        Timestamp::try_from(t).map(Self)
    }
}

impl FromStr for UtcDateTime {
    type Err = ParseError;

    /// The relaxed RFC 3339 form (see [`parse`](crate::parse)).
    fn from_str(s: &str) -> Result<Self, ParseError> {
        parse::parse_relaxed(s).map(Self)
    }
}

impl core_fmt::Display for UtcDateTime {
    /// `2024-01-02 03:04:05.120 UTC`.
    fn fmt(&self, f: &mut core_fmt::Formatter<'_>) -> core_fmt::Result {
        fmt::write_datetime(f, self.naive(), ' ')?;
        f.write_str(" UTC")
    }
}

impl core_fmt::Debug for UtcDateTime {
    /// `2024-01-02T03:04:05.120Z`.
    fn fmt(&self, f: &mut core_fmt::Formatter<'_>) -> core_fmt::Result {
        fmt::write_datetime(f, self.naive(), 'T')?;
        f.write_str("Z")
    }
}

impl serde::Serialize for UtcDateTime {
    /// RFC 3339, AutoSi fraction, `Z`.
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&format_args!("{self:?}"))
    }
}

impl<'de> serde::Deserialize<'de> for UtcDateTime {
    /// A string in the relaxed RFC 3339 form.
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = UtcDateTime;

            fn expecting(&self, f: &mut core_fmt::Formatter<'_>) -> core_fmt::Result {
                f.write_str("an RFC 3339 formatted date and time string")
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<UtcDateTime, E> {
                v.parse().map_err(E::custom)
            }
        }
        deserializer.deserialize_str(Visitor)
    }
}

impl Add<SignedDuration> for UtcDateTime {
    type Output = Self;

    /// Panics outside the range.
    fn add(self, d: SignedDuration) -> Self {
        self.checked_add(d)
            .expect("`UtcDateTime + SignedDuration` overflowed")
    }
}

impl Sub<SignedDuration> for UtcDateTime {
    type Output = Self;

    /// Panics outside the range.
    fn sub(self, d: SignedDuration) -> Self {
        self.checked_sub(d)
            .expect("`UtcDateTime - SignedDuration` overflowed")
    }
}

impl Add<std::time::Duration> for UtcDateTime {
    type Output = Self;

    /// Panics outside the range.
    fn add(self, d: std::time::Duration) -> Self {
        self.0
            .checked_add(d)
            .map(Self)
            .expect("`UtcDateTime + Duration` overflowed")
    }
}

impl Sub<std::time::Duration> for UtcDateTime {
    type Output = Self;

    /// Panics outside the range.
    fn sub(self, d: std::time::Duration) -> Self {
        self.0
            .checked_sub(d)
            .map(Self)
            .expect("`UtcDateTime - Duration` overflowed")
    }
}

impl AddAssign<SignedDuration> for UtcDateTime {
    fn add_assign(&mut self, d: SignedDuration) {
        *self = *self + d;
    }
}

impl SubAssign<SignedDuration> for UtcDateTime {
    fn sub_assign(&mut self, d: SignedDuration) {
        *self = *self - d;
    }
}

impl Sub for UtcDateTime {
    type Output = SignedDuration;

    /// `self - rhs` (negative when `rhs` is later).
    fn sub(self, rhs: Self) -> SignedDuration {
        self.duration_since(rhs)
    }
}

/// What the platform reads from a [`SignedDuration`] beyond jiff's own
/// accessors.
pub trait SignedDurationExt {
    /// Whole milliseconds, truncated toward zero; saturated at the `i64`
    /// range (2.9 × 10⁸ years).
    fn as_millis_i64(&self) -> i64;
}

impl SignedDurationExt for SignedDuration {
    fn as_millis_i64(&self) -> i64 {
        let ms = self.as_millis();
        i64::try_from(ms).unwrap_or(if ms < 0 { i64::MIN } else { i64::MAX })
    }
}

/// A duration of whole days (24 hours each).
///
/// Panics when the duration does not fit (as `chrono::Duration::days` did).
pub fn days(n: i64) -> SignedDuration {
    SignedDuration::from_hours(n.checked_mul(24).expect("days out of bounds"))
}
