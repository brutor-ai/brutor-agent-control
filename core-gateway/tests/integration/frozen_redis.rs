// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A Redis that can be paused mid-test.
//!
//! A TCP relay in front of the REAL test Redis. Frozen, it keeps every
//! socket open and passes nothing on, in either direction: what a paused
//! Redis container (`docker pause`) or a stalled network looks like to the
//! gateway, and the case a closed socket does not cover (nothing fails, the
//! answer just never comes). Thawed, what it held is passed on.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub struct FrozenRedis {
    frozen: Arc<AtomicBool>,
    pub url: String,
}

impl FrozenRedis {
    pub fn freeze(&self) {
        self.frozen.store(true, Ordering::SeqCst);
    }

    pub fn thaw(&self) {
        self.frozen.store(false, Ordering::SeqCst);
    }

    pub async fn manager(&self) -> redis::aio::ConnectionManager {
        let client = redis::Client::open(self.url.as_str()).expect("relay url");
        redis::aio::ConnectionManager::new(client)
            .await
            .expect("connect through the relay")
    }
}

async fn pump<R, W>(mut from: R, mut to: W, frozen: Arc<AtomicBool>)
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = match from.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        while frozen.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        if to.write_all(&buf[..n]).await.is_err() {
            return;
        }
    }
}

/// A relay to the test Redis, thawed.
pub async fn frozen_redis() -> FrozenRedis {
    let target = crate::common::test_redis_url();
    let info = redis::Client::open(target.as_str())
        .expect("TEST_REDIS_URL")
        .get_connection_info()
        .clone();
    let (host, port) = match &info.addr {
        redis::ConnectionAddr::Tcp(h, p) => (h.clone(), *p),
        other => panic!("the relay needs a plain TCP test Redis, not {other:?}"),
    };
    let db = info.redis.db;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = listener.local_addr().unwrap().port();
    let frozen = Arc::new(AtomicBool::new(false));
    let f = frozen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((client, _)) = listener.accept().await else {
                return;
            };
            let Ok(upstream) = tokio::net::TcpStream::connect((host.as_str(), port)).await else {
                continue;
            };
            let (cr, cw) = client.into_split();
            let (ur, uw) = upstream.into_split();
            tokio::spawn(pump(cr, uw, f.clone()));
            tokio::spawn(pump(ur, cw, f.clone()));
        }
    });
    FrozenRedis {
        frozen,
        url: format!("redis://127.0.0.1:{local}/{db}"),
    }
}
