// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The wire format, pinned. Every expected string below is what the
//! platform wrote and read before the move to jiff (chrono 0.4.44); the
//! move was checked against chrono itself on 2,000,000 random instants
//! (every writer) and 6,000,000 generated and mutated strings (both
//! readers, the instant or the exact error message).

use brutor_time::{CivilDateTime, ParseErrorKind, SecondsFormat, SignedDuration, UtcDateTime};

fn at(secs: i64, nanos: u32) -> UtcDateTime {
    UtcDateTime::from_unix(secs, nanos).expect("in range")
}

/// 2023-11-14T22:13:20Z
const T: i64 = 1_700_000_000;

#[test]
fn json_carries_three_six_or_nine_fraction_digits_and_z() {
    let cases = [
        (0, "2023-11-14T22:13:20Z"),
        (100_000_000, "2023-11-14T22:13:20.100Z"),
        (120_000_000, "2023-11-14T22:13:20.120Z"),
        (123_400_000, "2023-11-14T22:13:20.123400Z"),
        (123_456_000, "2023-11-14T22:13:20.123456Z"),
        (123_456_700, "2023-11-14T22:13:20.123456700Z"),
        (1, "2023-11-14T22:13:20.000000001Z"),
    ];
    for (nanos, want) in cases {
        let t = at(T, nanos);
        assert_eq!(serde_json::to_string(&t).unwrap(), format!("\"{want}\""));
        assert_eq!(format!("{t:?}"), want);
        let back: UtcDateTime = serde_json::from_str(&format!("\"{want}\"")).unwrap();
        assert_eq!(back, t);
    }
}

#[test]
fn rfc3339_writes_plus_zero_and_each_precision() {
    let t = at(T, 123_400_000);
    assert_eq!(t.to_rfc3339(), "2023-11-14T22:13:20.123400+00:00");
    assert_eq!(at(T, 0).to_rfc3339(), "2023-11-14T22:13:20+00:00");
    let want = [
        (SecondsFormat::Secs, "2023-11-14T22:13:20"),
        (SecondsFormat::Millis, "2023-11-14T22:13:20.123"),
        (SecondsFormat::Micros, "2023-11-14T22:13:20.123400"),
        (SecondsFormat::Nanos, "2023-11-14T22:13:20.123400000"),
        (SecondsFormat::AutoSi, "2023-11-14T22:13:20.123400"),
    ];
    for (form, base) in want {
        assert_eq!(t.to_rfc3339_opts(form, true), format!("{base}Z"));
        assert_eq!(t.to_rfc3339_opts(form, false), format!("{base}+00:00"));
    }
}

#[test]
fn display_is_space_separated_with_utc() {
    assert_eq!(at(T, 0).to_string(), "2023-11-14 22:13:20 UTC");
    assert_eq!(
        at(T, 120_000_000).to_string(),
        "2023-11-14 22:13:20.120 UTC"
    );
}

#[test]
fn years_outside_four_digits_carry_their_sign() {
    // 0000-01-01 and the year before it.
    let y0 = UtcDateTime::parse_rfc3339("0000-01-01T00:00:00Z").unwrap();
    assert_eq!(format!("{y0:?}"), "0000-01-01T00:00:00Z");
    let before = y0 - SignedDuration::from_secs(1);
    assert_eq!(format!("{before:?}"), "-0001-12-31T23:59:59Z");
    assert_eq!(before.to_rfc3339(), "-0001-12-31T23:59:59+00:00");
}

#[test]
fn strftime_patterns_in_use_write_what_they_did() {
    let t = at(T, 123_456_789);
    let cases = [
        ("%Y-%m-%dT%H", "2023-11-14T22"),
        ("%Y-%m-%d", "2023-11-14"),
        ("%Y-%m-%dT%H:%M:%SZ", "2023-11-14T22:13:20Z"),
        ("%Y%m%dT%H%M%SZ", "20231114T221320Z"),
        ("%H:%M", "22:13"),
        ("%Y%m%d-%H%M%S", "20231114-221320"),
        ("%Y%m%d", "20231114"),
        ("%Y-%m-%dT%H:%M:%S%.6fZ", "2023-11-14T22:13:20.123456Z"),
        ("%Y-%m-%dT%H:%M:%S%.3fZ", "2023-11-14T22:13:20.123Z"),
    ];
    for (f, want) in cases {
        assert_eq!(t.format(f).to_string(), want, "{f}");
    }
    assert_eq!(
        at(T, 0).format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string(),
        "2023-11-14T22:13:20.000000Z"
    );
}

#[test]
fn epoch_values_round_down_before_1970() {
    let t = at(-1, 500_000_000); // 1969-12-31T23:59:59.5Z
    assert_eq!(t.unix_seconds(), -1);
    assert_eq!(t.unix_millis(), -500);
    assert_eq!(t.subsec_nanos(), 500_000_000);
    assert_eq!(format!("{t:?}"), "1969-12-31T23:59:59.500Z");
}

#[test]
fn relaxed_reader_accepts_what_it_always_did() {
    let want = at(1_704_067_200, 0); // 2024-01-01T00:00:00Z
    for s in [
        "2024-01-01T00:00:00Z",
        "2024-01-01t00:00:00z",
        "2024-01-01 00:00:00Z",
        "2024-01-01T00:00:00+00:00",
        "2024-01-01T00:00:00-00:00",
        "2024-01-01T00:00:00+0000",
        "2024-01-01T00:00:00 UTC",
        "2024-01-01T00:00:00 utc",
        "2024-01-01T00:00:00 +00:00",
        "+002024-01-01T00:00:00Z",
        "2024-1-01T00:00:00Z",
        "2024-01-01T00:00:00Z ",
        " 2024-01-01T00:00:00Z",
    ] {
        assert_eq!(s.parse::<UtcDateTime>(), Ok(want), "{s:?}");
    }
    assert_eq!(
        "2024-01-01T01:00:00\u{2212}01:00".parse::<UtcDateTime>(),
        Ok(at(1_704_074_400, 0))
    );
    assert_eq!(
        "2024-01-01T00:00:00.1234567891Z".parse::<UtcDateTime>(),
        Ok(at(1_704_067_200, 123_456_789))
    );
}

#[test]
fn relaxed_reader_refuses_with_the_same_messages() {
    let cases = [
        ("2024-01-01T00:00:00+01", "premature end of input"),
        ("2024-01-01T00:00Z", "input contains invalid characters"),
        (
            "2024-01-01T00:00:00,5Z",
            "input contains invalid characters",
        ),
        ("2024-01-01T00:00:00+00:00:00", "trailing input"),
        ("2024-01-01T24:00:00Z", "input is out of range"),
        ("2024-01-01T00:00:00.Z", "input contains invalid characters"),
        (
            "2024-01-01T00:00:00[UTC]",
            "input contains invalid characters",
        ),
        ("2024-01-01T00:00:00Z[UTC]", "trailing input"),
        ("2024-01-01T00:00:00+24:00", "input is out of range"),
        ("2023-02-29T00:00:00Z", "input is out of range"),
        ("2024-01-01", "premature end of input"),
        ("", "premature end of input"),
    ];
    for (s, msg) in cases {
        let e = s.parse::<UtcDateTime>().unwrap_err();
        assert_eq!(e.to_string(), msg, "{s:?}");
        let j: Result<UtcDateTime, _> = serde_json::from_str(&serde_json::to_string(s).unwrap());
        assert!(j.unwrap_err().to_string().starts_with(msg), "{s:?}");
    }
    let e = "2024-01-01T24:00:00Z".parse::<UtcDateTime>().unwrap_err();
    assert_eq!(e.kind(), ParseErrorKind::OutOfRange);
    assert_eq!(format!("{e:?}"), "ParseError(OutOfRange)");
}

#[test]
fn json_refuses_a_non_string_as_it_did() {
    let e = serde_json::from_str::<UtcDateTime>("5").unwrap_err();
    assert_eq!(
        e.to_string(),
        "invalid type: integer `5`, expected an RFC 3339 formatted date and time string at line 1 column 1"
    );
}

#[test]
fn strict_reader_is_rfc3339() {
    assert_eq!(
        UtcDateTime::parse_rfc3339("2024-01-01 00:00:00z"),
        Ok(at(1_704_067_200, 0))
    );
    assert_eq!(
        UtcDateTime::parse_rfc3339("2024-01-01T00:00:00.5+01:00"),
        Ok(at(1_704_063_600, 500_000_000))
    );
    let cases = [
        (
            "2024-01-01T00:00:00+0000",
            "input contains invalid characters",
        ),
        (
            "2024-01-01T00:00:00 UTC",
            "input contains invalid characters",
        ),
        ("2024-1-01T00:00:00Z", "input contains invalid characters"),
        ("2024-01-01T00:00:00Z ", "trailing input"),
        (
            "+002024-01-01T00:00:00Z",
            "input contains invalid characters",
        ),
        ("2024-01-01T00:00Z", "premature end of input"),
        ("2024-01-01T00:00:00+24:00", "input is out of range"),
        ("2024-01-01T00:00:00+00:60", "input is out of range"),
    ];
    for (s, msg) in cases {
        assert_eq!(
            UtcDateTime::parse_rfc3339(s).unwrap_err().to_string(),
            msg,
            "{s:?}"
        );
    }
}

#[test]
fn the_strict_reader_also_answers_the_offset() {
    let (t, off) = UtcDateTime::parse_rfc3339_with_offset("2026-05-23T10:00:00.5+02:00").unwrap();
    assert_eq!(t, at(1_779_523_200, 500_000_000));
    assert_eq!(off.seconds(), 7200);
    let (_, z) = UtcDateTime::parse_rfc3339_with_offset("2026-05-23T08:00:00Z").unwrap();
    assert_eq!(z.seconds(), 0);
}

/// A leap second is the instant it always was in arithmetic, epoch values
/// and the database: the next second. It is now written that way.
#[test]
fn a_leap_second_reads_as_the_next_second() {
    let t = UtcDateTime::parse_rfc3339("2016-12-31T23:59:60.5Z").unwrap();
    assert_eq!(t.unix_millis(), 1_483_228_800_500);
    assert_eq!(format!("{t:?}"), "2017-01-01T00:00:00.500Z");
    assert_eq!(
        "2016-12-31T23:59:60Z".parse::<UtcDateTime>(),
        Ok(at(1_483_228_800, 0))
    );
    assert_eq!(
        UtcDateTime::from_unix(1_483_228_799, 1_500_000_000),
        Some(at(1_483_228_800, 500_000_000))
    );
    assert_eq!(UtcDateTime::from_unix(1_483_228_798, 1_500_000_000), None);
}

/// Instants beyond jiff's range (years past ±9999, the last hours of
/// 9999-12-31) used to be accepted; they are out of range now.
#[test]
fn instants_beyond_the_range_are_out_of_range() {
    for s in ["9999-12-31T23:59:59Z", "+10000-01-01T00:00:00Z"] {
        let e = s.parse::<UtcDateTime>().unwrap_err();
        assert_eq!(e.kind(), ParseErrorKind::OutOfRange, "{s}");
    }
    assert!(UtcDateTime::parse_rfc3339("9999-12-30T22:00:00Z").is_ok());
}

#[test]
fn arithmetic_is_jiff_with_chrono_signs() {
    let a = at(T, 0);
    let b = a + SignedDuration::from_secs(90);
    assert_eq!(b - a, SignedDuration::from_secs(90));
    assert_eq!(a - b, SignedDuration::from_secs(-90));
    assert_eq!(b - SignedDuration::from_secs(90), a);
    assert_eq!(
        a + std::time::Duration::from_millis(1500),
        at(T + 1, 500_000_000)
    );
    assert_eq!(brutor_time::days(2), SignedDuration::from_hours(48));
    assert_eq!(
        UtcDateTime::MAX.checked_add(SignedDuration::from_secs(1)),
        None
    );
}

#[test]
fn civil_date_time_writes_as_it_did() {
    let dt = CivilDateTime::from(at(T, 123_400_000).naive());
    assert_eq!(
        serde_json::to_string(&dt).unwrap(),
        "\"2023-11-14T22:13:20.123400\""
    );
    assert_eq!(format!("{dt:?}"), "2023-11-14T22:13:20.123400");
    assert_eq!(dt.to_string(), "2023-11-14 22:13:20.123400");
    assert_eq!(at(T, 0).date().to_string(), "2023-11-14");
}
