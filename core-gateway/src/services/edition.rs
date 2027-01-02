// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Which edition this process is
//!
//! There is no build flag. A process is the **Enterprise Edition** when its
//! composition holds anything that belongs to an Enterprise feature, and the
//! **Community Edition** when it holds nothing of the kind. A state as
//! `AppState::new` leaves it is a Community composition; every Enterprise
//! piece says so when it is installed ([`Composition::enterprise_piece`]),
//! and `tests/edition_start_guard.rs` fails when one installs itself without
//! saying so.
//!
//! Its consumers: the Enterprise-data check at start
//! (`services::edition_guard`), and `GET /v1/version`, which reports for
//! every Enterprise feature of the boundary ([`ENTERPRISE_FEATURES`]) whether
//! the composition holds it and whether the licence grants it
//! ([`Composition::capabilities`]), and names the API document the
//! composition serves with its digest ([`api_digest`]).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use serde_json::Value;
use sha2::{Digest, Sha256};

/// Every Enterprise feature of the edition boundary (`enterprise_features`
/// of `editions.yaml`), sorted: the ids `GET /v1/version` reports a
/// capability for, whether or not this process is composed of them. The
/// control plane's `/version` reports the same ids; `check_editions.py`
/// holds this list equal to the boundary file.
pub const ENTERPRISE_FEATURES: &[&str] = &[
    "batch_jobs",
    "clustering",
    "deployment",
    "discovery",
    "knowledge_base",
    "mcp_registry",
    "multi_tenant",
    "policy_as_code",
    "portal",
    "private_networks",
    "prompt_cache",
    "response_cache",
    "runtime_hooks",
    "traffic_import",
];

/// The prefix of the API document's name; the edition follows it
/// (`core-community`, `core-enterprise`).
pub const API_DOCUMENT_PREFIX: &str = "core";

/// One Enterprise feature, as `GET /v1/version` reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
pub struct Capability {
    /// The process is composed of the feature: its routes, state and tasks
    /// are here.
    pub available: bool,
    /// The licence grants the feature; null in a composition without a
    /// licence (the Community Edition).
    pub licensed: Option<bool>,
}

/// SHA-256 (lowercase hex) of the RFC 8785 (JCS) text of an OpenAPI
/// `document` without `info.version`: the version is the one member that
/// changes with a release and not with the API, and the recorded documents
/// mask it. The digest of a recording is the digest of the composition it
/// was recorded from; a client generated from one compares the two. The
/// control plane computes its own the same way.
pub fn api_digest(document: &Value) -> String {
    let mut released = document.clone();
    if let Some(info) = released.get_mut("info").and_then(Value::as_object_mut) {
        info.remove("version");
    }
    hex::encode(Sha256::digest(
        crate::services::jcs::canonicalize(&released).as_bytes(),
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Edition {
    Community,
    Enterprise,
}

impl Edition {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Community => "community",
            Self::Enterprise => "enterprise",
        }
    }
}

/// The Enterprise features this process is composed of, by the feature names
/// of `editions.yaml` (`enterprise_features`). Empty in a Community Edition.
#[derive(Clone, Debug, Default)]
pub struct Composition {
    enterprise: BTreeSet<&'static str>,
    /// What the composition is entitled to, when one of its extensions
    /// grants entitlements (`Extension::entitlements`); `None` when none
    /// does.
    entitlements: Option<BTreeMap<String, bool>>,
    /// The extensions left out because the composition is not entitled to
    /// them: `(entitlement, extension)`.
    withheld: Vec<(&'static str, &'static str)>,
    /// What the licence grants of each Enterprise feature, when one of the
    /// extensions grants entitlements (`Entitlements::licensed`); `None`
    /// when none does.
    licensed: Option<BTreeMap<String, bool>>,
    /// The digest of the API document the composition serves
    /// ([`api_digest`]), recorded once, when its router is built.
    api_digest: OnceLock<String>,
}

impl Composition {
    /// Nothing Enterprise: what `AppState::new` holds.
    pub fn community() -> Self {
        Self::default()
    }

    /// An Enterprise piece of `feature` was installed on this state. Called
    /// by the piece's own `install`, so that the edition is what is
    /// composed, not what somebody declared.
    pub fn enterprise_piece(&mut self, feature: &'static str) {
        self.enterprise.insert(feature);
    }

    /// The Enterprise features installed, sorted.
    pub fn enterprise_features(&self) -> Vec<&'static str> {
        self.enterprise.iter().copied().collect()
    }

    /// The entitlements the composition's grantor states, by name.
    pub fn set_entitlements(&mut self, entitlements: BTreeMap<String, bool>) {
        self.entitlements = Some(entitlements);
    }

    /// The entitlements of the composition; `None` when no extension grants
    /// any (the Community Edition).
    pub fn entitlements(&self) -> Option<&BTreeMap<String, bool>> {
        self.entitlements.as_ref()
    }

    /// `extension` was left out: the composition is not entitled to
    /// `entitlement`.
    pub fn withhold(&mut self, entitlement: &'static str, extension: &'static str) {
        if !self.withheld.contains(&(entitlement, extension)) {
            self.withheld.push((entitlement, extension));
        }
    }

    /// The extensions left out, as `(entitlement, extension)`.
    pub fn withheld(&self) -> &[(&'static str, &'static str)] {
        &self.withheld
    }

    /// What the licence grants of each Enterprise feature, by id.
    pub fn set_licensed(&mut self, licensed: BTreeMap<String, bool>) {
        self.licensed = Some(licensed);
    }

    /// The API document the composition serves: its digest is recorded the
    /// first time, when the router is built; every listener serves the same
    /// document.
    pub fn record_served_document(&self, document: &Value) {
        self.api_digest.get_or_init(|| api_digest(document));
    }

    /// The digest of the document the composition serves; `None` before
    /// its router is built.
    pub fn api_digest(&self) -> Option<&str> {
        self.api_digest.get().map(String::as_str)
    }

    /// The name of the API document the composition serves.
    pub fn api_document(&self) -> String {
        format!("{API_DOCUMENT_PREFIX}-{}", self.edition().as_str())
    }

    /// Every Enterprise feature of the boundary, by id: whether the
    /// composition holds it, and whether the licence grants it (`None`
    /// without a licence; a feature the licence states nothing of is not
    /// granted).
    pub fn capabilities(&self) -> BTreeMap<&'static str, Capability> {
        ENTERPRISE_FEATURES
            .iter()
            .map(|&feature| {
                let licensed = self
                    .licensed
                    .as_ref()
                    .map(|licensed| licensed.get(feature).copied().unwrap_or(false));
                (
                    feature,
                    Capability {
                        available: self.enterprise.contains(feature),
                        licensed,
                    },
                )
            })
            .collect()
    }

    pub fn edition(&self) -> Edition {
        if self.enterprise.is_empty() {
            Edition::Community
        } else {
            Edition::Enterprise
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_installed_is_the_community_edition() {
        let composition = Composition::community();
        assert_eq!(composition.edition(), Edition::Community);
        assert!(composition.enterprise_features().is_empty());
    }

    #[test]
    fn a_community_composition_reports_every_feature_unavailable_and_unlicensed() {
        let composition = Composition::community();
        let capabilities = composition.capabilities();
        assert_eq!(
            capabilities.keys().copied().collect::<Vec<_>>(),
            ENTERPRISE_FEATURES
        );
        for (feature, capability) in capabilities {
            assert_eq!(
                capability,
                Capability {
                    available: false,
                    licensed: None
                },
                "{feature}"
            );
        }
        assert_eq!(composition.api_document(), "core-community");
    }

    #[test]
    fn the_capabilities_are_what_is_composed_and_what_the_licence_grants() {
        let mut composition = Composition::community();
        composition.enterprise_piece("portal");
        // The licence gate is an Enterprise piece but not a feature.
        composition.enterprise_piece("licence");
        composition.set_licensed(BTreeMap::from([
            ("portal".to_string(), true),
            ("knowledge_base".to_string(), false),
        ]));
        let capabilities = composition.capabilities();
        assert_eq!(capabilities.len(), ENTERPRISE_FEATURES.len());
        assert!(!capabilities.contains_key("licence"));
        assert_eq!(
            capabilities["portal"],
            Capability {
                available: true,
                licensed: Some(true)
            }
        );
        assert_eq!(
            capabilities["knowledge_base"],
            Capability {
                available: false,
                licensed: Some(false)
            }
        );
        // A feature the licence states nothing of is not granted.
        assert_eq!(capabilities["batch_jobs"].licensed, Some(false));
        assert_eq!(composition.api_document(), "core-enterprise");
    }

    #[test]
    fn the_ids_are_sorted_and_distinct() {
        let mut sorted = ENTERPRISE_FEATURES.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted, ENTERPRISE_FEATURES);
    }

    #[test]
    fn the_api_digest_ignores_the_version_and_nothing_else() {
        let document = serde_json::json!({
            "openapi": "3.1.0",
            "info": {"title": "t", "version": "1.2.3"},
            "paths": {"/a": {}}
        });
        let mut released = document.clone();
        released["info"]["version"] = serde_json::json!("9.9.9");
        assert_eq!(api_digest(&document), api_digest(&released));
        let mut unversioned = document.clone();
        unversioned["info"]
            .as_object_mut()
            .expect("info")
            .remove("version");
        assert_eq!(api_digest(&document), api_digest(&unversioned));
        let mut other = document.clone();
        other["paths"]["/b"] = serde_json::json!({});
        assert_ne!(api_digest(&document), api_digest(&other));
        // The digest is of the JCS text: member order does not matter.
        let reordered: Value = serde_json::from_str(
            r#"{"paths": {"/a": {}}, "info": {"version": "0", "title": "t"}, "openapi": "3.1.0"}"#,
        )
        .expect("JSON");
        assert_eq!(api_digest(&document), api_digest(&reordered));
        // A known vector: SHA-256 of `{"info":{"title":"t"},"openapi":"3.1.0","paths":{"/a":{}}}`,
        // which the control plane's digest pins too.
        assert_eq!(
            api_digest(&document),
            hex::encode(Sha256::digest(
                br#"{"info":{"title":"t"},"openapi":"3.1.0","paths":{"/a":{}}}"#
            ))
        );
    }

    #[test]
    fn the_served_document_is_recorded_once() {
        let composition = Composition::community();
        assert_eq!(composition.api_digest(), None);
        let first = serde_json::json!({"info": {"title": "first"}});
        composition.record_served_document(&first);
        composition.record_served_document(&serde_json::json!({"info": {"title": "second"}}));
        assert_eq!(composition.api_digest(), Some(api_digest(&first).as_str()));
    }

    #[test]
    fn one_enterprise_piece_is_the_enterprise_edition() {
        let mut composition = Composition::community();
        composition.enterprise_piece("portal");
        composition.enterprise_piece("portal");
        composition.enterprise_piece("knowledge_base");
        assert_eq!(composition.edition(), Edition::Enterprise);
        assert_eq!(
            composition.enterprise_features(),
            vec!["knowledge_base", "portal"]
        );
    }
}
