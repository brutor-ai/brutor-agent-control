// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The two RFC 3339 readers the platform has always accepted.
//!
//! - [`parse_rfc3339`]: the strict grammar of RFC 3339 §5.6 (a four-digit
//!   year, two-digit fields, `T`, `t` or a space between date and time, any
//!   number of fraction digits of which the first nine count, `Z`, `z` or
//!   `±hh:mm` with an offset below 24 hours, a leap second `:60`).
//! - [`parse_relaxed`]: what every timestamp in a JSON body and every
//!   `str::parse` has accepted: fields without padding, signed years,
//!   whitespace between components, `UTC` as the offset, the offset's colon
//!   optional, trailing whitespace.
//!
//! Both answer the same error kinds, in the same order, as the readers the
//! platform used before (chrono 0.4), so an error message a client sees is
//! unchanged. Two differences remain, both documented on [`crate::UtcDateTime`]:
//! instants outside jiff's range (years beyond ±9999) are out of range, and
//! a leap second (`23:59:60.5`) reads as the instant it always stood for in
//! arithmetic, the next second (`00:00:00.5`).

use core::fmt;

use jiff::civil;
use jiff::tz::Offset;
use jiff::{SignedDuration, Timestamp};

/// Why a date-time string was refused.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ParseError(ParseErrorKind);

/// The kind of a [`ParseError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ParseErrorKind {
    /// A field is outside its range (month 13, an offset of 24 hours, an
    /// instant outside the representable range).
    OutOfRange,
    /// No instant matches the fields.
    Impossible,
    /// A field is missing.
    NotEnough,
    /// A character that the grammar does not allow there.
    Invalid,
    /// The input ends early.
    TooShort,
    /// Input remains after the date-time.
    TooLong,
    /// The format string is not understood.
    BadFormat,
}

impl ParseError {
    pub(crate) const fn out_of_range() -> Self {
        OUT_OF_RANGE
    }

    /// The kind of the error.
    pub const fn kind(&self) -> ParseErrorKind {
        self.0
    }
}

impl fmt::Debug for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ParseError").field(&self.0).finish()
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            ParseErrorKind::OutOfRange => "input is out of range",
            ParseErrorKind::Impossible => "no possible date and time matching input",
            ParseErrorKind::NotEnough => "input is not enough for unique date and time",
            ParseErrorKind::Invalid => "input contains invalid characters",
            ParseErrorKind::TooShort => "premature end of input",
            ParseErrorKind::TooLong => "trailing input",
            ParseErrorKind::BadFormat => "bad or unsupported format string",
        })
    }
}

impl std::error::Error for ParseError {}

type Result<T> = core::result::Result<T, ParseError>;

const OUT_OF_RANGE: ParseError = ParseError(ParseErrorKind::OutOfRange);
const INVALID: ParseError = ParseError(ParseErrorKind::Invalid);
const TOO_SHORT: ParseError = ParseError(ParseErrorKind::TooShort);
const TOO_LONG: ParseError = ParseError(ParseErrorKind::TooLong);

/// One second in nanoseconds.
const NANOS_PER_SEC: u32 = 1_000_000_000;

/// The fields of a parsed date-time, before they become an instant.
struct Fields {
    year: i32,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    /// 0..=59; a leap second is 59 with `nanos` of a second or more.
    second: u8,
    /// 0..2_000_000_000.
    nanos: u32,
    /// Seconds east of UTC.
    offset: i32,
}

/// A date that exists, or out of range (as the readers have always said).
fn date(year: i32, month: u8, day: u8) -> Result<civil::Date> {
    let year = i16::try_from(year).map_err(|_| OUT_OF_RANGE)?;
    civil::Date::new(year, month as i8, day as i8).map_err(|_| OUT_OF_RANGE)
}

/// An offset strictly within ±24 hours, or out of range.
fn offset_in_range(offset: i32) -> Result<i32> {
    if offset.unsigned_abs() < 86_400 {
        Ok(offset)
    } else {
        Err(OUT_OF_RANGE)
    }
}

/// The instant the fields name: the civil time at the offset. A leap
/// second's extra second is carried into the next second.
fn instant(f: &Fields, d: civil::Date) -> Result<Timestamp> {
    let civil = d.at(f.hour as i8, f.minute as i8, f.second as i8, 0);
    let at = Offset::UTC.to_timestamp(civil).map_err(|_| OUT_OF_RANGE)?;
    let shift = SignedDuration::new(-i64::from(f.offset), f.nanos as i32);
    at.checked_add(shift).map_err(|_| OUT_OF_RANGE)
}

/// One ASCII digit at `bytes[i]`.
fn digit(bytes: &[u8], i: usize) -> Result<u8> {
    match bytes[i] {
        b @ b'0'..=b'9' => Ok(b - b'0'),
        _ => Err(INVALID),
    }
}

/// A non-negative number of `min` to `max` digits; more than `max` digits
/// stop at `max`.
fn number(s: &str, min: usize, max: usize) -> Result<(&str, i64)> {
    let bytes = s.as_bytes();
    if bytes.len() < min {
        return Err(TOO_SHORT);
    }
    let mut n = 0i64;
    for (i, c) in bytes.iter().take(max).copied().enumerate() {
        if !c.is_ascii_digit() {
            return if i < min {
                Err(INVALID)
            } else {
                Ok((&s[i..], n))
            };
        }
        n = n
            .checked_mul(10)
            .and_then(|n| n.checked_add(i64::from(c - b'0')))
            .ok_or(OUT_OF_RANGE)?;
    }
    Ok((&s[max.min(bytes.len())..], n))
}

/// At least one fraction digit; the first nine are nanoseconds, the rest
/// are skipped.
fn nanosecond(s: &str) -> Result<(&str, u32)> {
    const SCALE: [u32; 10] = [
        0,
        100_000_000,
        10_000_000,
        1_000_000,
        100_000,
        10_000,
        1_000,
        100,
        10,
        1,
    ];
    let before = s.len();
    let (s, v) = number(s, 1, 9)?;
    let consumed = before - s.len();
    // At most nine digits: below 10^9, so it fits and the scale cannot overflow.
    let v = v as u32 * SCALE[consumed];
    Ok((s.trim_start_matches(|c: char| c.is_ascii_digit()), v))
}

/// An offset: `Z`/`z`, or a sign (`+`, `-`, U+2212) with two hour digits,
/// the separator `colon` consumes, and two minute digits (00–59).
fn timezone_offset(mut s: &str, colon: fn(&str) -> Result<&str>) -> Result<(&str, i32)> {
    if let Some(b'Z' | b'z') = s.as_bytes().first() {
        return Ok((&s[1..], 0));
    }
    fn two(s: &str) -> Result<(u8, u8)> {
        let b = s.as_bytes();
        if b.len() < 2 {
            Err(TOO_SHORT)
        } else {
            Ok((b[0], b[1]))
        }
    }
    let negative = match s.chars().next() {
        Some('+') => {
            s = &s[1..];
            false
        }
        Some('-') => {
            s = &s[1..];
            true
        }
        Some('\u{2212}') => {
            s = &s['\u{2212}'.len_utf8()..];
            true
        }
        Some(_) => return Err(INVALID),
        None => return Err(TOO_SHORT),
    };
    let hours = match two(s)? {
        (h1 @ b'0'..=b'9', h2 @ b'0'..=b'9') => i32::from((h1 - b'0') * 10 + (h2 - b'0')),
        _ => return Err(INVALID),
    };
    s = &s[2..];
    s = colon(s)?;
    let minutes = match two(s) {
        Ok((m1 @ b'0'..=b'5', m2 @ b'0'..=b'9')) => i32::from((m1 - b'0') * 10 + (m2 - b'0')),
        Ok((b'6'..=b'9', b'0'..=b'9')) => return Err(OUT_OF_RANGE),
        Ok(_) => return Err(INVALID),
        Err(_) => return Err(TOO_SHORT),
    };
    s = &s[2..];
    let seconds = hours * 3600 + minutes * 60;
    Ok((s, if negative { -seconds } else { seconds }))
}

/// Exactly one `:`.
fn colon(s: &str) -> Result<&str> {
    match s.as_bytes().first() {
        Some(b':') => Ok(&s[1..]),
        Some(_) => Err(INVALID),
        None => Err(TOO_SHORT),
    }
}

/// Any run of `:` and whitespace, possibly empty.
fn colon_or_space(s: &str) -> Result<&str> {
    Ok(s.trim_start_matches(|c: char| c == ':' || c.is_whitespace()))
}

/// RFC 3339, strictly (see the module documentation): the instant and the
/// offset it was written at, in seconds east of UTC.
pub(crate) fn parse_rfc3339(s: &str) -> Result<(Timestamp, i32)> {
    let bytes = s.as_bytes();
    if bytes.len() < 19 {
        return Err(TOO_SHORT);
    }
    let year = i32::from(digit(bytes, 0)?) * 1000
        + i32::from(digit(bytes, 1)?) * 100
        + i32::from(digit(bytes, 2)?) * 10
        + i32::from(digit(bytes, 3)?);
    if bytes[4] != b'-' {
        return Err(INVALID);
    }
    let month = digit(bytes, 5)? * 10 + digit(bytes, 6)?;
    if bytes[7] != b'-' {
        return Err(INVALID);
    }
    let day = digit(bytes, 8)? * 10 + digit(bytes, 9)?;
    let d = date(year, month, day)?;
    if !matches!(bytes[10], b'T' | b't' | b' ') {
        return Err(INVALID);
    }
    let hour = digit(bytes, 11)? * 10 + digit(bytes, 12)?;
    if bytes[13] != b':' {
        return Err(INVALID);
    }
    let minute = digit(bytes, 14)? * 10 + digit(bytes, 15)?;
    if bytes[16] != b':' {
        return Err(INVALID);
    }
    let second = digit(bytes, 17)? * 10 + digit(bytes, 18)?;
    let (second, leap) = if second == 60 {
        (59, NANOS_PER_SEC)
    } else {
        (second, 0)
    };
    // Bytes 0..19 are ASCII, so 19 and 20 are character boundaries.
    let (rest, nanos) = if bytes.get(19) == Some(&b'.') {
        let (rest, n) = nanosecond(&s[20..])?;
        (rest, leap + n)
    } else {
        (&s[19..], leap)
    };
    if hour > 23 || minute > 59 || second > 59 {
        return Err(OUT_OF_RANGE);
    }
    let (rest, offset) = timezone_offset(rest, colon)?;
    if !rest.is_empty() {
        return Err(TOO_LONG);
    }
    let offset = offset_in_range(offset)?;
    let f = Fields {
        year,
        month,
        day,
        hour,
        minute,
        second,
        nanos,
        offset,
    };
    Ok((instant(&f, d)?, offset))
}

/// `Item::Literal`: the exact text, after nothing is trimmed.
fn literal<'a>(s: &'a str, lit: &str) -> Result<&'a str> {
    if s.len() < lit.len() {
        return Err(TOO_SHORT);
    }
    s.strip_prefix(lit).ok_or(INVALID)
}

/// An unsigned field of up to `width` digits, after leading whitespace,
/// within `range`.
fn field(s: &str, width: usize, range: core::ops::RangeInclusive<i64>) -> Result<(&str, i64)> {
    let (s, v) = number(s.trim_start(), 1, width)?;
    if range.contains(&v) {
        Ok((s, v))
    } else {
        Err(OUT_OF_RANGE)
    }
}

/// The year: an explicit sign takes any number of digits, otherwise up to
/// four.
fn year(s: &str) -> Result<(&str, i32)> {
    let s = s.trim_start();
    let (s, v) = if let Some(rest) = s.strip_prefix('-') {
        let (s, v) = number(rest, 1, usize::MAX)?;
        (s, 0i64.checked_sub(v).ok_or(OUT_OF_RANGE)?)
    } else if let Some(rest) = s.strip_prefix('+') {
        number(rest, 1, usize::MAX)?
    } else {
        number(s, 1, 4)?
    };
    Ok((s, i32::try_from(v).map_err(|_| OUT_OF_RANGE)?))
}

/// The relaxed reader (see the module documentation).
pub(crate) fn parse_relaxed(s: &str) -> Result<Timestamp> {
    let (s, year) = year(s)?;
    let s = literal(s.trim_start(), "-")?;
    let (s, month) = field(s, 2, 1..=12)?;
    let s = literal(s.trim_start(), "-")?;
    let (s, day) = field(s, 2, 1..=31)?;
    let s = match s.as_bytes().first() {
        Some(b'T' | b't' | b' ') => &s[1..],
        Some(_) => return Err(INVALID),
        None => return Err(TOO_SHORT),
    };
    let (s, hour) = field(s, 2, 0..=23)?;
    let s = literal(s.trim_start(), ":")?;
    let (s, minute) = field(s, 2, 0..=59)?;
    let s = literal(s.trim_start(), ":")?;
    let (s, second) = field(s, 2, 0..=60)?;
    let (s, nanos) = match s.strip_prefix('.') {
        Some(rest) => nanosecond(rest)?,
        None => (s, 0),
    };
    let s = s.trim_start();
    let (s, offset) = if s.len() >= 3 && s.as_bytes()[..3].eq_ignore_ascii_case(b"UTC") {
        (&s[3..], 0)
    } else {
        timezone_offset(s, colon_or_space)?
    };
    if !s.trim_start().is_empty() {
        return Err(TOO_LONG);
    }
    // The ranges above make these narrowings exact.
    let (second, leap) = if second == 60 {
        (59, NANOS_PER_SEC)
    } else {
        (second as u8, 0)
    };
    let f = Fields {
        year,
        month: month as u8,
        day: day as u8,
        hour: hour as u8,
        minute: minute as u8,
        second,
        nanos: leap + nanos,
        offset,
    };
    let d = date(f.year, f.month, f.day)?;
    offset_in_range(f.offset)?;
    instant(&f, d)
}
