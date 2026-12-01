// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! What a call's client address and user agent say about where a credential
//! is used from, reduced to what detection needs and nothing more: the
//! address's network (a /24 or /48 prefix), its class and label, and the
//! client's `<product>/<major>` label. The full address never leaves the
//! audit row.
//!
//! * [`prefix`]: the network and the special-range classes (loopback,
//!   private, shared address space, link-local).
//! * [`cloud_ranges`]: the cloud providers' published ranges from the
//!   operator's directory (`BRUTOR_CLOUD_IP_RANGES_DIR`): class `cloud`
//!   with an `aws:<region>`, `gcp:<scope>` or `azure:<region>` label.
//! * [`mmdb`]: the operator's IP intelligence databases
//!   (`BRUTOR_IP_INTEL_MMDB_PATH`): an `as<asn>:<CC>` label for class `other`.
//! * [`client_label`]: the client of a user agent.
//! * [`fetch`]: the operator's tool that downloads and verifies the range
//!   files (`--fetch-cloud-ip-ranges`). The gateway itself never downloads.
//! * [`key_refusal`]: the identity policy's one rule on network classes
//!   (`key_refused_network_classes`), decided for an API key's call.
//!
//! [`Classification`] holds what is loaded; it is reloaded off the audit
//! writer when the files change, and read once per batch.
//!
//! Detection aid, with one exception: nothing on an authentication, policy,
//! limit or routing path reads a class or a label, except the identity
//! policy's rule in [`key_refusal`], called once from
//! `identity_policy::judge_call` (`tests/network_class_not_enforced_guard.rs`).

pub mod client_label;
pub mod cloud_ranges;
pub mod fetch;
pub mod key_refusal;
pub mod mmdb;
pub mod prefix;

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, SystemTime};

use brutor_time::UtcDateTime;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;

pub use client_label::client_label;
pub use prefix::{NetworkClass, classify, prefix, special_class};

/// The credential kinds whose use is sighted. Platform service keys, human
/// sessions and anonymous callers never are.
const SIGHTED_KINDS: [&str; 4] = ["api_key", "workload_token", "brutor_token", "x509_svid"];

/// Between a Brutor token's own id and the credential it was exchanged from,
/// in its reference (`brutor_token:<jti>←<parent>`).
const BRUTOR_TOKEN_PARENT_SEPARATOR: char = '\u{2190}';

/// How often the loaded files are checked for a change.
pub const RELOAD_EVERY: Duration = Duration::from_secs(600);

/// How often a stale range file is warned about.
pub const STALE_WARNING_EVERY: Duration = Duration::from_secs(24 * 3600);

/// The key a credential's sightings are stored under, or `None` when calls
/// of this kind are not sighted: the credential reference, except that a
/// Brutor token is sighted under the credential it was exchanged from (one
/// workload, however many tokens), and an X.509 SVID under its SPIFFE ID
/// without the certificate's hash (one workload, however many certificates).
pub fn sighting_key(credential_kind: &str, credential_ref: &str) -> Option<String> {
    if !SIGHTED_KINDS.contains(&credential_kind) || credential_ref.is_empty() {
        return None;
    }
    let key = match credential_kind {
        "brutor_token" => credential_ref
            .split_once(BRUTOR_TOKEN_PARENT_SEPARATOR)
            .map_or(credential_ref, |(_, parent)| parent),
        "x509_svid" => credential_ref
            .split_once('#')
            .map_or(credential_ref, |(id, _)| id),
        _ => credential_ref,
    };
    (!key.is_empty()).then(|| key.to_string())
}

// ── settings ───────────────────────────────────────────────────────────────

/// Where the classification reads its files from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settings {
    /// `BRUTOR_CLOUD_IP_RANGES_DIR`.
    pub ranges_dir: Option<PathBuf>,
    /// `BRUTOR_IP_INTEL_MMDB_PATH`, at most two.
    pub mmdb_paths: Vec<PathBuf>,
}

impl Settings {
    /// The settings `env` configures. Refused: more than two databases.
    pub fn from_env(env: &crate::env_registry::Env) -> Result<Self, crate::env_registry::EnvError> {
        use crate::env_registry::{EnvError, Problem};
        let mmdb_paths: Vec<PathBuf> = env
            .list(&crate::env_vars::BRUTOR_IP_INTEL_MMDB_PATH)
            .into_iter()
            .map(PathBuf::from)
            .collect();
        if mmdb_paths.len() > mmdb::MAX_FILES {
            return Err(EnvError(vec![Problem::Invalid {
                name: crate::env_vars::BRUTOR_IP_INTEL_MMDB_PATH.name,
                expected: "at most two database paths, comma-separated".to_string(),
            }]));
        }
        Ok(Self {
            ranges_dir: env.path(&crate::env_vars::BRUTOR_CLOUD_IP_RANGES_DIR),
            mmdb_paths,
        })
    }

    pub fn is_configured(&self) -> bool {
        self.ranges_dir.is_some() || !self.mmdb_paths.is_empty()
    }
}

// ── the facts of one address ───────────────────────────────────────────────

/// What an audit row records about its client address.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(from = "FactsForm", into = "FactsForm")]
pub struct NetworkFacts {
    pub source_network: String,
    pub network_class: NetworkClass,
    /// `aws:<region>`, `gcp:<scope>`, `azure:<region>` for `cloud`;
    /// `as<asn>[:<CC>]` or `<CC>` for `other` with a database loaded.
    pub network_label: Option<Arc<str>>,
}

/// [`NetworkFacts`] as the spool holds them (the label as a plain string).
#[derive(serde::Serialize, serde::Deserialize)]
struct FactsForm {
    source_network: String,
    network_class: NetworkClass,
    network_label: Option<String>,
}

impl From<FactsForm> for NetworkFacts {
    fn from(f: FactsForm) -> Self {
        Self {
            source_network: f.source_network,
            network_class: f.network_class,
            network_label: f.network_label.map(Arc::from),
        }
    }
}

impl From<NetworkFacts> for FactsForm {
    fn from(f: NetworkFacts) -> Self {
        Self {
            source_network: f.source_network,
            network_class: f.network_class,
            network_label: f.network_label.map(|l| l.to_string()),
        }
    }
}

/// What the audit writer has recorded of an audit row's client address.
/// Every build site leaves a row [`Unstamped`](NetworkStamp::Unstamped):
/// the request path never computes it. The writer stamps each row once,
/// from one snapshot per batch ([`Snapshot::stamp`]), before the row lands
/// or is spooled stamped; a row spooled before the writer took it is
/// stamped when it is replayed. Outside the audit chain.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkStamp {
    /// Not stamped yet.
    #[default]
    Unstamped,
    /// Stamped: the row has no client address, or one that does not parse.
    NoAddress,
    /// Stamped with its address's facts.
    Facts(NetworkFacts),
}

impl NetworkStamp {
    /// The `source_network`, `network_class` and `network_label` columns.
    pub fn columns(&self) -> (Option<&str>, Option<&'static str>, Option<&str>) {
        match self {
            NetworkStamp::Facts(f) => (
                Some(f.source_network.as_str()),
                Some(f.network_class.as_str()),
                f.network_label.as_deref(),
            ),
            NetworkStamp::Unstamped | NetworkStamp::NoAddress => (None, None, None),
        }
    }

    /// The facts, when the row was stamped with some.
    pub fn facts(&self) -> Option<&NetworkFacts> {
        match self {
            NetworkStamp::Facts(f) => Some(f),
            NetworkStamp::Unstamped | NetworkStamp::NoAddress => None,
        }
    }
}

/// What is loaded: the ranges, the databases, and what happened to each
/// file.
#[derive(Debug)]
pub struct Snapshot {
    ranges: cloud_ranges::Table,
    ranges_status: cloud_ranges::RangesStatus,
    mmdb: mmdb::Databases,
    mmdb_status: mmdb::MmdbStatus,
    loaded_at: Option<UtcDateTime>,
    fingerprint: Fingerprint,
}

impl Default for Snapshot {
    fn default() -> Self {
        Self {
            ranges: cloud_ranges::Table::empty(),
            ranges_status: cloud_ranges::RangesStatus::default(),
            mmdb: mmdb::Databases::empty(),
            mmdb_status: mmdb::MmdbStatus::default(),
            loaded_at: None,
            fingerprint: Fingerprint::default(),
        }
    }
}

impl Snapshot {
    /// Load what `settings` names (blocking: run it off the async workers).
    pub fn load(settings: &Settings, now: UtcDateTime) -> Self {
        let fingerprint = Fingerprint::of(settings);
        let (ranges, ranges_status) = match &settings.ranges_dir {
            Some(dir) => cloud_ranges::load(dir, now),
            None => (
                cloud_ranges::Table::empty(),
                cloud_ranges::RangesStatus::default(),
            ),
        };
        let (mmdb, mmdb_status) = mmdb::Databases::load(&settings.mmdb_paths);
        Self {
            ranges,
            ranges_status,
            mmdb,
            mmdb_status,
            loaded_at: Some(now),
            fingerprint,
        }
    }

    /// The facts of `ip`: its network, its class (special ranges first,
    /// then the cloud ranges, else `other`) and its label.
    pub fn facts(&self, ip: IpAddr) -> NetworkFacts {
        let source_network = prefix(ip);
        if let Some(class) = special_class(ip) {
            return NetworkFacts {
                source_network,
                network_class: class,
                network_label: None,
            };
        }
        if let Some(label) = self.ranges.lookup(ip) {
            return NetworkFacts {
                source_network,
                network_class: NetworkClass::Cloud,
                network_label: Some(Arc::clone(label)),
            };
        }
        NetworkFacts {
            source_network,
            network_class: NetworkClass::Other,
            network_label: self.mmdb.label(ip),
        }
    }

    /// The facts of an audit row's `client_ip`: `None` when it has none, and
    /// when it does not parse (counted in
    /// `brutor_source_network_unparsed_total`).
    pub fn facts_of(&self, client_ip: Option<&str>) -> Option<NetworkFacts> {
        let raw = client_ip?;
        match raw.trim().parse::<IpAddr>() {
            Ok(ip) => Some(self.facts(ip)),
            Err(_) => {
                metrics::counter!("brutor_source_network_unparsed_total").increment(1);
                None
            }
        }
    }

    /// Stamp `log` with its client address's facts, once: a row already
    /// stamped (a stamped batch spooled whole and replayed) keeps what it
    /// carries. An address that does not parse is stamped with none and
    /// counted (`brutor_source_network_unparsed_total`) the one time.
    pub fn stamp(&self, log: &mut crate::models::db::ProxyLogInsert) {
        if log.network != NetworkStamp::Unstamped {
            return;
        }
        log.network = match self.facts_of(log.client_ip.as_deref()) {
            Some(facts) => NetworkStamp::Facts(facts),
            None => NetworkStamp::NoAddress,
        };
    }

    /// Each loaded provider's file and its age level at `now`.
    pub fn provider_ages(
        &self,
        now: UtcDateTime,
    ) -> Vec<(cloud_ranges::Provider, cloud_ranges::AgeLevel)> {
        self.ranges_status
            .providers
            .iter()
            .filter(|p| p.loaded)
            .filter_map(|p| Some((p.provider, cloud_ranges::age_level(p.fetched_at?, now))))
            .collect()
    }

    /// The providers whose loaded file is stale at `now`.
    pub fn stale_providers(&self, now: UtcDateTime) -> Vec<cloud_ranges::Provider> {
        self.provider_ages(now)
            .into_iter()
            .filter(|(_, level)| !level.usable())
            .map(|(provider, _)| provider)
            .collect()
    }

    /// Whether the loaded ranges can tell `cloud` from `other` at `now`: the
    /// directory is configured and its provenance read, it lists at least
    /// one provider, and every listed provider loaded and is not stale. A
    /// provider that failed to load leaves an address it publishes counted
    /// as `other`, so the ranges are not usable.
    pub fn ranges_usable(&self, now: UtcDateTime) -> bool {
        let ranges = &self.ranges_status;
        ranges.configured
            && ranges.error.is_none()
            && !ranges.providers.is_empty()
            && ranges.providers.iter().all(|p| {
                p.loaded
                    && p.fetched_at
                        .is_some_and(|t| cloud_ranges::age_level(t, now).usable())
            })
    }

    /// The status the internal route answers with, each loaded file's age
    /// level and staleness judged at `now`.
    pub fn status_json(&self, now: UtcDateTime) -> Value {
        let mut ranges = self.ranges_status.clone();
        for p in &mut ranges.providers {
            p.judge_age(now);
        }
        ranges.stale = ranges.providers.iter().any(|p| p.stale);
        json!({
            "cloud_ranges": ranges.to_json(),
            "mmdb": self.mmdb_status.to_json(),
            "loaded_at": self.loaded_at.map(|t| t.to_rfc3339_opts(brutor_time::SecondsFormat::Secs, true)),
        })
    }
}

/// What a reload compares: `PROVENANCE.json`'s modification time and hash,
/// and each database's modification time and size.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Fingerprint {
    provenance: Option<(Option<SystemTime>, String)>,
    databases: Vec<Option<(SystemTime, u64)>>,
}

impl Fingerprint {
    fn of(settings: &Settings) -> Self {
        let provenance = settings.ranges_dir.as_deref().map(provenance_mark);
        let databases = settings
            .mmdb_paths
            .iter()
            .map(|path| {
                std::fs::metadata(path)
                    .ok()
                    .and_then(|m| Some((m.modified().ok()?, m.len())))
            })
            .collect();
        Self {
            provenance,
            databases,
        }
    }
}

fn provenance_mark(dir: &Path) -> (Option<SystemTime>, String) {
    let path = dir.join(cloud_ranges::PROVENANCE_FILE);
    let modified = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
    let hash = cloud_ranges::read_capped(&path)
        .map(|bytes| cloud_ranges::sha256_hex(&bytes))
        .unwrap_or_default();
    (modified, hash)
}

/// The classification the gateway reads: one loaded [`Snapshot`], swapped
/// whole when the files change. Cloning shares it.
#[derive(Clone, Debug)]
pub struct Classification {
    current: Arc<RwLock<Arc<Snapshot>>>,
}

impl Default for Classification {
    fn default() -> Self {
        Self::unconfigured()
    }
}

impl Classification {
    /// Nothing loaded: special ranges, `other`, no labels.
    pub fn unconfigured() -> Self {
        Self::with(Snapshot::default())
    }

    pub fn with(snapshot: Snapshot) -> Self {
        Self {
            current: Arc::new(RwLock::new(Arc::new(snapshot))),
        }
    }

    /// What is loaded now. Read it once per batch.
    pub fn snapshot(&self) -> Arc<Snapshot> {
        Arc::clone(&self.current.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Replace what is loaded.
    pub fn install(&self, snapshot: Snapshot) {
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(snapshot);
    }

    /// Load `settings` now (off the async workers) and install it.
    pub async fn load(&self, settings: &Settings) {
        let settings = settings.clone();
        match tokio::task::spawn_blocking(move || Snapshot::load(&settings, UtcDateTime::now()))
            .await
        {
            Ok(snapshot) => self.install(snapshot),
            Err(e) => {
                tracing::error!(error = %e, "network classification load failed; keeping what is loaded")
            }
        }
    }

    /// Load when the files changed since the last load. Returns whether it
    /// reloaded.
    pub async fn reload_if_changed(&self, settings: &Settings) -> bool {
        let loaded = self.snapshot().fingerprint.clone();
        let probe = settings.clone();
        let now = tokio::task::spawn_blocking(move || Fingerprint::of(&probe)).await;
        match now {
            Ok(now) if now != loaded => {
                self.load(settings).await;
                tracing::info!("network classification reloaded: its files changed");
                true
            }
            _ => false,
        }
    }

    /// The reload loop: load what `settings` names unless it is what is
    /// loaded (the builder loads it before the gateway serves), then every
    /// [`RELOAD_EVERY`] reload what changed, publish the ranges' age, and
    /// keep the range-age alert in
    /// step: `medium` while the oldest loaded file is older than 14 days,
    /// `critical` past 25 days and once it is stale (older than 30 days,
    /// with at most a warning a day in the log), resolved when every file is
    /// fresh again.
    pub async fn run(
        self,
        settings: Settings,
        db: PgPool,
        every: Duration,
        shutdown: CancellationToken,
    ) {
        self.reload_if_changed(&settings).await;
        let mut last_warning: Option<std::time::Instant> = None;
        let mut tick = tokio::time::interval(every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = tick.tick() => {
                    self.reload_if_changed(&settings).await;
                    self.signal_staleness(&db, &mut last_warning, UtcDateTime::now()).await;
                }
            }
        }
    }

    async fn signal_staleness(
        &self,
        db: &PgPool,
        last_warning: &mut Option<std::time::Instant>,
        now: UtcDateTime,
    ) {
        let snapshot = self.snapshot();
        for p in &snapshot.ranges_status.providers {
            if let (true, Some(at)) = (p.loaded, p.fetched_at) {
                metrics::gauge!("brutor_cloud_ip_ranges_age_seconds", "provider" => p.provider.as_str())
                    .set((now - at).as_secs().max(0) as f64);
            }
        }
        let ages = snapshot.provider_ages(now);
        let worst = ages
            .iter()
            .map(|(_, level)| *level)
            .max()
            .unwrap_or(cloud_ranges::AgeLevel::Fresh);
        let stale = snapshot.stale_providers(now);
        metrics::gauge!("brutor_cloud_ip_ranges_stale").set(if stale.is_empty() {
            0.0
        } else {
            1.0
        });
        metrics::gauge!("brutor_cloud_ip_ranges_age_level").set(worst.gauge());
        let Some(alert) = range_age_alert(&ages) else {
            // Every loaded file is fresh: the alert, if raised, is over.
            let resolved =
                range_age_alert(&[(cloud_ranges::Provider::Aws, cloud_ranges::AgeLevel::Warning)])
                    .unwrap_or_else(|| unreachable!("a warning raises the alert"));
            if let Err(e) = crate::services::system_alerts::resolve_recovered(
                db,
                &resolved,
                "the cloud IP range files were refreshed",
            )
            .await
            {
                tracing::warn!(error = %e, "the cloud IP ranges age alert could not be resolved");
            }
            return;
        };
        if !stale.is_empty() && last_warning.is_none_or(|at| at.elapsed() >= STALE_WARNING_EVERY) {
            *last_warning = Some(std::time::Instant::now());
            tracing::warn!(
                providers = ?stale.iter().map(|p| p.as_str()).collect::<Vec<_>>(),
                "cloud IP range files are older than {} days: run --fetch-cloud-ip-ranges again",
                cloud_ranges::STALE_AFTER_DAYS
            );
        }
        if let Err(e) = crate::services::system_alerts::raise(db, alert).await {
            tracing::warn!(error = %e, "the cloud IP ranges age alert could not be raised");
        }
    }
}

/// The installation's one range-age platform alert, for the loaded files'
/// ages: `None` while every file is fresh. Its dedup key names no provider,
/// so a warning is raised to critical in place; its severity is the oldest
/// file's ([`cloud_ranges::AgeLevel::alert_severity`]) and it names the
/// providers at that level.
pub fn range_age_alert(
    ages: &[(cloud_ranges::Provider, cloud_ranges::AgeLevel)],
) -> Option<crate::services::system_alerts::SystemAlertInput> {
    use crate::services::system_alerts::{AlertCategory, SystemAlertInput};
    use cloud_ranges::AgeLevel;
    let worst = ages.iter().map(|(_, level)| *level).max()?;
    let severity = worst.alert_severity()?;
    let names: Vec<&str> = ages
        .iter()
        .filter(|(_, level)| *level == worst)
        .map(|(p, _)| p.as_str())
        .collect();
    let which = names.join(", ");
    let refresh = "Run the gateway's --fetch-cloud-ip-ranges again, or schedule it with --every.";
    let (title, message) = match worst {
        AgeLevel::Stale => (
            "Cloud IP range files are out of date".to_string(),
            format!(
                "The published IP range files of {which} were fetched more than {} days ago (or \
                 carry a fetch time ahead of the clock). Calls from addresses the providers added \
                 since are classified as other, and an identity policy that refuses API keys from \
                 cloud or other networks now refuses them as unverified. {refresh}",
                cloud_ranges::STALE_AFTER_DAYS
            ),
        ),
        _ => (
            "Cloud IP range files are getting old".to_string(),
            format!(
                "The published IP range files of {which} were fetched more than {} days ago. At {} \
                 days they are stale: an identity policy that refuses API keys from cloud or other \
                 networks then refuses them as unverified. {refresh}",
                if worst == AgeLevel::Critical {
                    cloud_ranges::CRITICAL_AFTER_DAYS
                } else {
                    cloud_ranges::WARNING_AFTER_DAYS
                },
                cloud_ranges::STALE_AFTER_DAYS
            ),
        ),
    };
    Some(SystemAlertInput {
        tenant_id: None,
        severity,
        category: AlertCategory::InfrastructureThreshold,
        source: "cloud_ip_ranges".to_string(),
        resource_type: None,
        resource_id: None,
        resource_name: None,
        error_code: Some("cloud_ip_ranges_age".to_string()),
        title,
        message,
        context: Some(json!({ "providers": names, "level": worst.as_str() })),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(client_ip: Option<&str>) -> crate::models::db::ProxyLogInsert {
        let mut row = crate::services::proxy_logger::build_proxy_log(
            "llm",
            &crate::models::auth::make_auth_context(crate::models::auth::AuthType::ApiKey, "t"),
            "POST",
            "/v1/proxy/llm/chat/completions",
            None,
            None,
            200,
            1.0,
            true,
            None,
            "corr",
        );
        row.client_ip = client_ip.map(str::to_string);
        row
    }

    fn facts(network: &str, class: NetworkClass, label: Option<&str>) -> NetworkStamp {
        NetworkStamp::Facts(NetworkFacts {
            source_network: network.to_string(),
            network_class: class,
            network_label: label.map(Arc::from),
        })
    }

    /// The writer's stamp: a row is built unstamped (no build site fills the
    /// facts), and the stamp gives it its address's network, class and
    /// label; a row with no address, or one that does not parse, is stamped
    /// with none, and only the unparsable one is counted.
    #[test]
    fn the_stamp_gives_a_row_its_addresss_facts_once() {
        let snapshot = Snapshot::default();
        let mut addressed = row(Some(" 203.0.113.77 "));
        assert_eq!(addressed.network, NetworkStamp::Unstamped);
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        metrics::with_local_recorder(&recorder, || {
            snapshot.stamp(&mut addressed);
            let mut none = row(None);
            snapshot.stamp(&mut none);
            assert_eq!(none.network, NetworkStamp::NoAddress);
            let mut garbage = row(Some("not-an-address"));
            snapshot.stamp(&mut garbage);
            assert_eq!(garbage.network, NetworkStamp::NoAddress);
            // Stamped once: a second stamp neither recomputes nor counts.
            snapshot.stamp(&mut garbage);
        });
        assert_eq!(
            addressed.network,
            facts("203.0.113.0/24", NetworkClass::Other, None)
        );
        let rendered = handle.render();
        let unparsed: Vec<&str> = rendered
            .lines()
            .filter(|l| l.starts_with("brutor_source_network_unparsed_total"))
            .collect();
        assert_eq!(
            unparsed,
            ["brutor_source_network_unparsed_total 1"],
            "{rendered}"
        );
    }

    /// A row already stamped keeps what it carries: a stamped batch spooled
    /// whole is landed with the facts of the snapshot it was stamped under,
    /// whatever is loaded when it is replayed.
    #[test]
    fn a_stamped_row_is_never_restamped() {
        let mut stamped = row(Some("203.0.113.77"));
        stamped.network = facts(
            "198.51.100.0/24",
            NetworkClass::Cloud,
            Some("aws:eu-west-1"),
        );
        Snapshot::default().stamp(&mut stamped);
        assert_eq!(
            stamped.network,
            facts(
                "198.51.100.0/24",
                NetworkClass::Cloud,
                Some("aws:eu-west-1")
            )
        );
        let mut none = row(Some("203.0.113.77"));
        none.network = NetworkStamp::NoAddress;
        Snapshot::default().stamp(&mut none);
        assert_eq!(none.network, NetworkStamp::NoAddress);
    }

    /// The stamp rides the spool: each state reads back as it was written,
    /// the class in the column's vocabulary.
    #[test]
    fn the_stamp_survives_the_spool() {
        for stamp in [
            NetworkStamp::Unstamped,
            NetworkStamp::NoAddress,
            facts("2001:db8:1::/48", NetworkClass::LinkLocal, None),
            facts(
                "198.51.100.0/24",
                NetworkClass::Cloud,
                Some("aws:eu-west-1"),
            ),
        ] {
            let mut log = row(Some("203.0.113.77"));
            log.network = stamp.clone();
            let back: crate::models::db::ProxyLogInsert =
                serde_json::from_slice(&serde_json::to_vec(&log).unwrap()).unwrap();
            assert_eq!(back.network, stamp);
        }
        let json = serde_json::to_value(facts(
            "198.51.100.0/24",
            NetworkClass::LinkLocal,
            Some("aws:eu-west-1"),
        ))
        .unwrap();
        assert_eq!(json["facts"]["network_class"], "link_local", "{json}");
        // The columns the writer binds, from each state.
        assert_eq!(NetworkStamp::Unstamped.columns(), (None, None, None));
        assert_eq!(NetworkStamp::NoAddress.columns(), (None, None, None));
        assert_eq!(
            facts(
                "198.51.100.0/24",
                NetworkClass::Cloud,
                Some("aws:eu-west-1")
            )
            .columns(),
            (
                Some("198.51.100.0/24"),
                Some("cloud"),
                Some("aws:eu-west-1")
            )
        );
    }

    #[test]
    fn the_sighting_key_of_each_kind() {
        assert_eq!(
            sighting_key("api_key", "api_key:k1").as_deref(),
            Some("api_key:k1")
        );
        assert_eq!(
            sighting_key("workload_token", "token:idp-1:spiffe://e.org/a").as_deref(),
            Some("token:idp-1:spiffe://e.org/a")
        );
        assert_eq!(
            sighting_key("brutor_token", "brutor_token:j1\u{2190}token:idp-1:sub").as_deref(),
            Some("token:idp-1:sub")
        );
        assert_eq!(
            sighting_key("x509_svid", "x509:spiffe://e.org/a#ab12").as_deref(),
            Some("x509:spiffe://e.org/a")
        );
    }

    #[test]
    fn calls_outside_the_ladder_are_never_sighted() {
        for kind in [
            "platform_service",
            "human_session",
            "anonymous",
            "",
            "unknown",
        ] {
            assert_eq!(sighting_key(kind, "api_key:k1"), None, "{kind}");
        }
        assert_eq!(sighting_key("api_key", ""), None);
        assert_eq!(sighting_key("brutor_token", "brutor_token:j\u{2190}"), None);
    }

    #[test]
    fn unconfigured_is_special_ranges_and_other() {
        let snapshot = Classification::unconfigured().snapshot();
        let facts = snapshot.facts_of(Some(" 10.1.2.3 ")).unwrap();
        assert_eq!(
            (facts.source_network.as_str(), facts.network_class),
            ("10.1.2.0/24", NetworkClass::Private)
        );
        let facts = snapshot.facts_of(Some("203.0.113.9")).unwrap();
        assert_eq!(
            (facts.network_class, facts.network_label),
            (NetworkClass::Other, None)
        );
        assert_eq!(snapshot.facts_of(Some("not an address")), None);
        assert_eq!(snapshot.facts_of(None), None);
        let status = snapshot.status_json(UtcDateTime::now());
        assert_eq!(status["cloud_ranges"]["configured"], false);
        assert_eq!(status["mmdb"]["configured"], false);
    }

    #[test]
    fn the_range_age_alert_is_one_per_installation_and_escalates_in_place() {
        use crate::services::system_alerts::{Severity, compute_dedup_key};
        use cloud_ranges::{AgeLevel, Provider};
        assert!(range_age_alert(&[]).is_none());
        assert!(range_age_alert(&[(Provider::Aws, AgeLevel::Fresh)]).is_none());
        let warning = range_age_alert(&[
            (Provider::Aws, AgeLevel::Warning),
            (Provider::Gcp, AgeLevel::Fresh),
        ])
        .unwrap();
        let critical = range_age_alert(&[
            (Provider::Aws, AgeLevel::Critical),
            (Provider::Gcp, AgeLevel::Warning),
        ])
        .unwrap();
        let stale = range_age_alert(&[
            (Provider::Aws, AgeLevel::Stale),
            (Provider::Gcp, AgeLevel::Stale),
        ])
        .unwrap();
        let key = |a: &crate::services::system_alerts::SystemAlertInput| {
            compute_dedup_key(
                a.tenant_id.as_deref(),
                a.category,
                &a.source,
                a.error_code.as_deref(),
            )
        };
        assert_eq!(key(&warning), key(&critical));
        assert_eq!(key(&critical), key(&stale));
        assert_eq!(warning.tenant_id, None);
        assert_eq!(
            (warning.severity, critical.severity, stale.severity),
            (Severity::Medium, Severity::Critical, Severity::Critical)
        );
        // It names the providers at the worst level.
        assert!(warning.message.contains("of aws were") && warning.message.contains("14 days"));
        assert!(critical.message.contains("of aws were") && critical.message.contains("25 days"));
        assert!(stale.message.contains("aws, gcp") && stale.message.contains("unverified"));
        assert_eq!(critical.context.unwrap()["level"], "critical");
    }
}
