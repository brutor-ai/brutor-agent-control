// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A gateway that starts before it can reach its database waits for it.
//!
//! The network rules of a new pod reach its node some seconds after it runs,
//! and what it sends until then is dropped. The gateway gave up after the
//! 5 s of its pool ("pool timed out while waiting for an open connection"),
//! exited, and only its second start worked.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use sqlx::PgPool;
use tokio::net::{TcpListener, TcpStream};

use brutor_gateway_core::builder::GatewayBuilder;

use crate::common::connectable_config;

/// A way to the database that swallows the first `swallowed` connections and
/// passes on every later one: its port, and how many it was asked for.
async fn way_that_opens_late(to: String, swallowed: usize) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((mut from, _)) = listener.accept().await {
            if count.fetch_add(1, Ordering::SeqCst) < swallowed {
                // Open and never answered, as a dropped packet is.
                held.push(from);
                continue;
            }
            let mut on = TcpStream::connect(&to).await.expect("the database");
            tokio::spawn(async move {
                tokio::io::copy_bidirectional(&mut from, &mut on).await.ok();
            });
        }
    });
    (port, asked)
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_start_waits_for_the_way_to_the_database(pool: PgPool) {
    let mut config = connectable_config(&pool);
    let options = pool.connect_options();
    let (port, asked) =
        way_that_opens_late(format!("{}:{}", options.get_host(), options.get_port()), 1).await;
    config.database_url = config.database_url.replacen(
        &format!("{}:{}", options.get_host(), options.get_port()),
        &format!("127.0.0.1:{port}"),
        1,
    );
    assert!(config.database_url.contains(&port.to_string()));

    let gateway = GatewayBuilder::new(config)
        .build()
        .await
        .expect("the second attempt reaches the database");
    let one: i32 = sqlx::query_scalar("SELECT 1")
        .fetch_one(&gateway.state.db)
        .await
        .expect("a query");
    assert_eq!(one, 1);
    assert!(asked.load(Ordering::SeqCst) >= 2);
}

/// What waiting does not change is said at once: a database that is not there.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_database_that_does_not_exist_is_refused_at_once(pool: PgPool) {
    let mut config = connectable_config(&pool);
    let name = pool
        .connect_options()
        .get_database()
        .expect("a name")
        .to_string();
    config.database_url = config.database_url.replacen(&name, "no_such_database", 1);
    let started = std::time::Instant::now();
    let error = match GatewayBuilder::new(config).build().await {
        Ok(_) => panic!("built on a database that is not there"),
        Err(error) => error.to_string(),
    };
    assert!(error.contains("no_such_database"), "{error}");
    assert!(started.elapsed() < Duration::from_secs(5), "{error}");
}
