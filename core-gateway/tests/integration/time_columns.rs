// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Timestamps through Postgres: what a `brutor_time::UtcDateTime` binds as a
//! `timestamptz` and a `CivilDateTime` as a `timestamp`, and what comes back,
//! in both of sqlx's formats (binary for a prepared statement, text for a
//! simple query). The database keeps microseconds: a finer fraction is cut
//! toward zero on the way in, before 2000 and 1970 too, as it always was.

use brutor_time::{CivilDateTime, SignedDuration, UtcDateTime};
use sqlx::{Executor, PgPool, Row};

fn at(s: &str) -> UtcDateTime {
    UtcDateTime::parse_rfc3339(s).expect("a time")
}

/// (bound, what Postgres holds, written as text in UTC).
const CASES: &[(&str, &str)] = &[
    ("2026-11-18T10:02:11Z", "2026-11-18 10:02:11+00"),
    ("2026-11-18T10:02:11.120Z", "2026-11-18 10:02:11.12+00"),
    (
        "2026-11-18T10:02:11.123456789Z",
        "2026-11-18 10:02:11.123456+00",
    ),
    ("2000-01-01T00:00:00.0000009Z", "2000-01-01 00:00:00+00"),
    ("1999-12-31T23:59:59.9999995Z", "2000-01-01 00:00:00+00"),
    ("1969-12-31T23:59:59.5Z", "1969-12-31 23:59:59.5+00"),
];

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_timestamptz_holds_the_instant_to_the_microsecond(pool: PgPool) {
    let mut conn = pool.acquire().await.unwrap();
    conn.execute("SET TIME ZONE 'UTC'").await.unwrap();
    for (bound, held) in CASES {
        let t = at(bound);
        let row = sqlx::query("SELECT $1::timestamptz::text AS text, $1::timestamptz AS back")
            .bind(t)
            .fetch_one(&mut *conn)
            .await
            .unwrap();
        assert_eq!(row.get::<String, _>("text"), *held, "{bound}");
        let back: UtcDateTime = row.get("back");
        assert_eq!(
            back.to_rfc3339(),
            at(&held.replace(' ', "T").replace("+00", "Z")).to_rfc3339()
        );
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_simple_query_reads_the_text_form_to_the_same_instant(pool: PgPool) {
    let mut conn = pool.acquire().await.unwrap();
    conn.execute("SET TIME ZONE 'Europe/Helsinki'")
        .await
        .unwrap();
    // A raw query is sent unprepared: Postgres answers in text, in the
    // session's zone.
    let rows = sqlx::raw_sql(
        "SELECT '2026-11-18 12:02:11.123456+02'::timestamptz AS t, \
                '2026-11-18 10:02:11.5'::timestamp AS c",
    )
    .fetch_all(&mut *conn)
    .await
    .unwrap();
    let t: UtcDateTime = rows[0].get("t");
    assert_eq!(format!("{t:?}"), "2026-11-18T10:02:11.123456Z");
    let c: CivilDateTime = rows[0].get("c");
    assert_eq!(format!("{c:?}"), "2026-11-18T10:02:11.500");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_timestamp_column_holds_the_civil_time(pool: PgPool) {
    let t = at("2026-11-18T10:02:11.123456789Z");
    let row = sqlx::query("SELECT $1::timestamp::text AS text, $1::timestamp AS back")
        .bind(t.civil())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(row.get::<String, _>("text"), "2026-11-18 10:02:11.123456");
    let back: CivilDateTime = row.get("back");
    assert_eq!(
        serde_json::to_string(&back).unwrap(),
        "\"2026-11-18T10:02:11.123456\""
    );
    assert_eq!(back.and_utc(), t - SignedDuration::from_nanos(789));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_array_of_instants_binds(pool: PgPool) {
    let ts = vec![at("2026-11-18T10:02:11Z"), at("2026-11-18T10:02:12.5Z")];
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM unnest($1::timestamptz[]) AS u(t) WHERE t > '2026-11-18 10:02:11+00'",
    )
    .bind(&ts)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(n, 1);
}
