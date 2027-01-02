// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The installation's list of allowed addresses, on a real PostgreSQL: what is
//! put into it, taken out, over or not readable holds within five seconds in
//! every copy of the gateway, on every client that was made before, with
//! nothing restarted.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use brutor_gateway_core::services::installation_list::{HOLDS, List, Opens, Settings};
use brutor_gateway_core::services::outbound_policy::{self, LIST, PolicyClient};
use brutor_gateway_core::services::tenant_networks::Purpose;
use brutor_gateway_core::services::upstream_send::ProviderClient;
use sqlx::PgPool;
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, ResponseTemplate};

/// Within how long a change holds everywhere.
const SOON: Duration = Duration::from_millis(5_500);

/// The address this machine has in its network: a private one that is neither
/// loopback, which no list opens, nor allowed by the tests' own setting.
fn here() -> IpAddr {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    // Nothing is sent: the operating system says which address it would use.
    socket.connect("192.0.2.1:9").expect("a network");
    socket.local_addr().unwrap().ip()
}

async fn add(pool: &PgPool, address: &str, ends_in_secs: Option<f64>) {
    sqlx::query(
        "INSERT INTO outbound_allowed_addresses \
         (id, address, reason, added_by, added_at, expires_at) \
         VALUES (left($1, 36), $1, 'a test', 'somebody', now(), now() + $2 * interval '1 second')",
    )
    .bind(address)
    .bind(ends_in_secs)
    .execute(pool)
    .await
    .unwrap();
}

async fn sql(pool: &PgPool, sql: &'static str) {
    sqlx::query(sql).execute(pool).await.unwrap();
}

/// Ask until the answer is `wanted`; how long that took.
async fn until(wanted: bool, mut asked: impl AsyncFnMut() -> bool) -> Duration {
    let began = Instant::now();
    while asked().await != wanted {
        assert!(began.elapsed() < Duration::from_secs(20), "never {wanted}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    began.elapsed()
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_change_of_the_list_holds_on_every_client_while_the_gateway_runs(pool: PgPool) {
    static OF_A_MODULE: PolicyClient = PolicyClient::new(Purpose::Mcp, |builder| builder);
    let server = MockServer::builder()
        .listener(std::net::TcpListener::bind((here(), 0)).unwrap())
        .start()
        .await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let (url, address) = (server.uri(), here().to_string());
    // Made before the list is known, and kept: the client of MCP servers,
    // agents and identity providers, and the one of models.
    let mut state = crate::common::new_state(pool.clone());
    // The one the gateway is built with, in place of the tests' own.
    let built = outbound_policy::with_gateway_settings(outbound_policy::client_builder());
    state.use_http_client(built.build().unwrap());
    let provider = ProviderClient::under_process_policy().unwrap();
    let settings = Settings::read(&["postgres://127.0.0.1:5432/x"], &[], &[])
        .unwrap()
        .without_this_machine();
    LIST.begin(pool.clone(), settings).await;

    let asked = async |client: reqwest::Client| client.get(&url).send().await.is_ok();
    // Whether all of them reach it. They always agree.
    let mut reached = async || {
        let clients = [
            state.http_client(Purpose::Mcp),
            provider.token_client(),
            OF_A_MODULE.get().unwrap(),
            outbound_policy::one_use_builder(Purpose::Mcp)
                .build()
                .unwrap(),
        ];
        let mut answers = Vec::new();
        for client in clients {
            answers.push(asked(client).await);
        }
        answers.push(outbound_policy::check_url(&url).is_ok());
        answers.push(outbound_policy::check_mcp_server_url(&url).is_ok());
        let first = answers[0];
        // A read of the list may fall between two of them.
        answers.iter().all(|one| *one == first) && first
    };
    let link = async || asked(outbound_policy::public_fetch_client()).await;
    let kept = || {
        [
            state.http_client(Purpose::Mcp),
            provider.token_client(),
            OF_A_MODULE.get().unwrap(),
        ]
    };
    for client in kept() {
        assert!(!asked(client).await, "refused by default");
    }

    add(&pool, &address, None).await;
    assert!(until(true, &mut reached).await < SOON);
    assert!(!link().await, "a link that nobody configured");
    sql(&pool, "DELETE FROM outbound_allowed_addresses").await;
    assert!(until(false, &mut reached).await < SOON);
    // Not one of them, with their connections still open.
    tokio::time::sleep(HOLDS).await;
    for client in kept() {
        assert!(!asked(client).await);
    }

    // An entry ends by itself.
    add(&pool, &address, Some(4.0)).await;
    until(true, &mut reached).await;
    assert!(until(false, &mut reached).await < Duration::from_secs(4) + SOON);
    sql(&pool, "DELETE FROM outbound_allowed_addresses").await;

    // A list that cannot be read allows nothing.
    add(&pool, &address, None).await;
    until(true, &mut reached).await;
    sql(
        &pool,
        "ALTER TABLE outbound_allowed_addresses RENAME TO away",
    )
    .await;
    assert!(until(false, &mut reached).await < SOON);
    sql(
        &pool,
        "ALTER TABLE away RENAME TO outbound_allowed_addresses",
    )
    .await;
    assert!(until(true, &mut reached).await < SOON);
}

/// Two copies of the gateway read for themselves, whatever the other does.
#[sqlx::test(migrations = "./tests/migrations")]
async fn two_copies_of_the_gateway_agree_within_five_seconds(pool: PgPool) {
    let mut copies: Vec<&'static List> = Vec::new();
    for _ in 0..2 {
        let copy: &'static List = Box::leak(Box::default());
        copy.begin(pool.clone(), Settings::default()).await;
        copies.push(copy);
        // Not in step with each other.
        tokio::time::sleep(Duration::from_millis(900)).await;
    }
    let ip: [IpAddr; 1] = ["10.20.0.7".parse().unwrap()];
    let all = |wanted: Opens| {
        let copies = &copies;
        async move || {
            let of = |copy: &&'static List| copy.now().map_or(Opens::No, |l| l.opens(None, &ip));
            copies.iter().all(|copy| of(copy) == wanted)
        }
    };
    assert!(until(true, all(Opens::No)).await < SOON);
    add(&pool, "10.20.0.0/24", None).await;
    assert!(until(true, all(Opens::Yes)).await < SOON);
    sql(&pool, "DELETE FROM outbound_allowed_addresses").await;
    assert!(until(true, all(Opens::No)).await < SOON);
}

/// What is ours is known by its name, by where it is, by what the operator
/// says and by where the database is; and an entry outside the limits holds
/// nowhere.
#[sqlx::test(migrations = "./tests/migrations")]
async fn nothing_of_ours_and_nothing_outside_the_limits_is_opened(pool: PgPool) {
    for entry in [
        "10.20.0.0/16",
        "10.21.0.0/16",
        "172.16.0.0/12",
        "mcp.corp.example",
    ] {
        add(&pool, entry, None).await;
    }
    let read = async |own: &[&str], limits: &[&str]| {
        let list: &'static List = Box::leak(Box::default());
        let settings = Settings::read(&["redis://10.20.0.8:6379"], own, limits).unwrap();
        list.begin(pool.clone(), settings).await;
        list.now().expect("entries")
    };
    let ip = |ip: &str| [ip.parse::<IpAddr>().unwrap()];
    let free = read(&["10.20.0.9", "10.21.5.0/24", "db.corp.example"], &[]).await;
    assert_eq!(free.opens(None, &ip("10.20.0.7")), Opens::Yes);
    let named = Some("mcp.corp.example");
    assert_eq!(free.opens(named, &ip("192.168.4.4")), Opens::Yes);
    let database: Option<String> = sqlx::query_scalar("SELECT host(inet_server_addr())")
        .fetch_one(&pool)
        .await
        .unwrap();
    let database = database.expect("the database is reached over TCP");
    for (host, ours) in [
        (None, "10.20.0.8"),
        (None, "10.20.0.9"),
        (None, "10.21.5.77"),
        (named, "10.20.0.9"),
        (named, database.as_str()),
        (named, "127.0.0.1"),
    ] {
        assert_eq!(free.opens(host, &ip(ours)), Opens::OneOfOurs, "{ours}");
    }
    let limited = read(&[], &["10.21.0.0/16", "*.other.example"]).await;
    assert_eq!(limited.opens(None, &ip("10.21.0.7")), Opens::Yes);
    assert_eq!(limited.opens(None, &ip("10.20.0.7")), Opens::No);
    assert_eq!(limited.opens(named, &ip("192.168.4.4")), Opens::No);
}
