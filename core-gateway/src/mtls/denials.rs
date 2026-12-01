// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The certificate deny list
//!
//! Certificates an administrator denied, by the RFC 8705 `x5t#S256` of the
//! leaf (base64url SHA-256 of its DER), per tenant
//! (`agent_certificate_denials`, written only by the control plane). A
//! denial is per certificate, not per agent: the agent's next certificate
//! has another thumbprint.
//!
//! * Loaded at start, on the `agent_certificate_denial` notification and by
//!   the trust bundles' 30 s safety poll ([`DENIALS_SQL`]); held as one
//!   per-tenant set swapped whole, with a generation.
//! * Asked on **every request** (rule 12a, before any revocation network
//!   call): a denial refuses the next request on an open connection, which
//!   is then closed after that answer.
//! * Asked in **every handshake** ([`super::CertificateTrust::denied_at_handshake`]):
//!   a leaf denied by every tenant that has a provider for its trust domain
//!   never completes one. A leaf denied by some of them only passes, and is
//!   refused per request by those tenants: a tenant cannot deny another
//!   tenant's agents.
//!
//! This module is the only reader of the deny sets
//! (`tests/proof_of_possession_guard.rs`).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use arc_swap::ArcSwap;
use base64::Engine as _;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

/// Every denial of every tenant.
pub const DENIALS_SQL: &str = "SELECT tenant_id, x5t_s256 FROM agent_certificate_denials";

/// base64url (no padding) SHA-256 of a certificate's DER: RFC 8705
/// `x5t#S256`.
pub fn x5t_s256(der: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(der))
}

/// The deny list of every tenant.
#[derive(Debug, Default)]
pub struct Denials {
    sets: ArcSwap<HashMap<String, HashSet<String>>>,
    generation: AtomicU64,
}

impl Denials {
    /// No denial.
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace every set with `rows` (`(tenant_id, x5t_s256)`).
    pub fn replace(&self, rows: impl IntoIterator<Item = (String, String)>) {
        let mut sets: HashMap<String, HashSet<String>> = HashMap::new();
        for (tenant, x5t) in rows {
            sets.entry(tenant).or_default().insert(x5t);
        }
        let changed = **self.sets.load() != sets;
        self.sets.store(Arc::new(sets));
        if changed {
            self.generation.fetch_add(1, Ordering::Relaxed);
        }
        metrics::gauge!("brutor_certificate_denials").set(self.total() as f64);
    }

    /// Read the list again. A read that fails keeps the list in force.
    pub async fn reload(&self, db: &PgPool) -> Result<(), sqlx::Error> {
        let rows: Vec<(String, String)> = sqlx::query_as(DENIALS_SQL).fetch_all(db).await?;
        self.replace(rows);
        Ok(())
    }

    /// Whether `tenant_id` denied the leaf of thumbprint `x5t_s256`.
    pub fn is_denied(&self, tenant_id: &str, x5t_s256: &str) -> bool {
        self.sets
            .load()
            .get(tenant_id)
            .is_some_and(|set| set.contains(x5t_s256))
    }

    /// The tenant's denials.
    pub fn count(&self, tenant_id: &str) -> usize {
        self.sets.load().get(tenant_id).map_or(0, HashSet::len)
    }

    fn total(&self) -> usize {
        self.sets.load().values().map(HashSet::len).sum()
    }

    /// Moves whenever the list changed.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_denial_is_the_tenants_own() {
        let denials = Denials::new();
        let x5t = x5t_s256(b"a certificate");
        assert_eq!(x5t.len(), 43);
        assert!(!denials.is_denied("tenant-a", &x5t));
        denials.replace([("tenant-a".to_string(), x5t.clone())]);
        assert!(denials.is_denied("tenant-a", &x5t));
        assert!(!denials.is_denied("tenant-b", &x5t));
        assert_eq!(denials.count("tenant-a"), 1);
        let before = denials.generation();
        denials.replace([("tenant-a".to_string(), x5t.clone())]);
        assert_eq!(denials.generation(), before, "the same list is no change");
        denials.replace([]);
        assert!(!denials.is_denied("tenant-a", &x5t));
        assert!(denials.generation() > before);
    }
}
