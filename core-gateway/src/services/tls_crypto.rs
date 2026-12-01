// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The process's rustls crypto provider.
//!
//! The dependency graph enables both of rustls's providers (`ring` through
//! reqwest and sqlx, `aws-lc-rs` through hyper-rustls and the AWS SDK), so
//! rustls cannot choose one by itself, and a client that names none panics
//! when it builds its TLS configuration: the redis crate on its first
//! `rediss://` connection, the egress relay's TLS to an `https://` proxy.
//! Those clients call
//! [`ensure_crypto_provider`] first. Every other TLS client of the gateway
//! names its provider.

/// Install `aws-lc-rs` as the process's provider, once. A provider that is
/// already installed stays.
pub fn ensure_crypto_provider() {
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        // Err: another part of the process installed one first. That one stands.
        let _installed = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}
