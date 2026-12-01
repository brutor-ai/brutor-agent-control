// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The writers: every digit the platform has always put on the wire.

use core::fmt::{self, Write};

use jiff::civil;

/// How many fraction digits an RFC 3339 string carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SecondsFormat {
    /// Whole seconds: `…:05`.
    Secs,
    /// Three digits: `…:05.120`.
    Millis,
    /// Six digits: `…:05.120000`.
    Micros,
    /// Nine digits: `…:05.120000000`.
    Nanos,
    /// None for a whole second, else three, six or nine digits, the fewest
    /// that hold the value exactly: `…:05`, `…:05.120`, `…:05.123400`,
    /// `…:05.123456700`. What JSON and `Debug` carry.
    AutoSi,
}

/// `YYYY-MM-DD`; a year outside 0000–9999 with its sign and at least four
/// digits (`-0001`).
pub(crate) fn write_date(w: &mut impl Write, d: civil::Date) -> fmt::Result {
    let year = d.year();
    if (0..=9999).contains(&year) {
        write!(w, "{year:04}")?;
    } else {
        write!(w, "{year:+05}")?;
    }
    write!(w, "-{:02}-{:02}", d.month(), d.day())
}

/// `HH:MM:SS` and the fraction `form` asks for.
pub(crate) fn write_time(w: &mut impl Write, t: civil::Time, form: SecondsFormat) -> fmt::Result {
    write!(w, "{:02}:{:02}:{:02}", t.hour(), t.minute(), t.second())?;
    let nano = t.subsec_nanosecond();
    match form {
        SecondsFormat::Secs => Ok(()),
        SecondsFormat::Millis => write!(w, ".{:03}", nano / 1_000_000),
        SecondsFormat::Micros => write!(w, ".{:06}", nano / 1_000),
        SecondsFormat::Nanos => write!(w, ".{nano:09}"),
        SecondsFormat::AutoSi => {
            if nano == 0 {
                Ok(())
            } else if nano % 1_000_000 == 0 {
                write!(w, ".{:03}", nano / 1_000_000)
            } else if nano % 1_000 == 0 {
                write!(w, ".{:06}", nano / 1_000)
            } else {
                write!(w, ".{nano:09}")
            }
        }
    }
}

/// `date` `sep` `time` with the AutoSi fraction.
pub(crate) fn write_datetime(w: &mut impl Write, dt: civil::DateTime, sep: char) -> fmt::Result {
    write_date(w, dt.date())?;
    w.write_char(sep)?;
    write_time(w, dt.time(), SecondsFormat::AutoSi)
}
