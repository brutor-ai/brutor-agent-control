// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The `aws_iam` subject: a signed AWS STS `GetCallerIdentity` request.
//!
//! The caller signs `POST Action=GetCallerIdentity&Version=2011-06-15` with
//! its own AWS credentials (SigV4), with the identity provider's
//! `X-Brutor-Server-Id` among the signed headers, and sends the request (not
//! the credentials) as the subject token: base64url (no padding) of the JSON
//! `{"method", "url", "headers", "body"}`. The gateway checks the request,
//! then sends it to STS itself: to a URL it builds from the region, never the
//! caller's string. STS verifies the signature and answers with the caller's
//! ARN. A captured request can be replayed only within the `X-Amz-Date`
//! window and only to this gateway's tenant whose server id it signed.
//!
//! **Partitions and FIPS.** The STS endpoints accepted are those of the AWS
//! partitions the operator lists (`BRUTOR_AWS_STS_PARTITIONS`: `aws`,
//! `aws-us-gov`, `aws-cn`; the commercial `aws` alone by default), and with
//! `BRUTOR_AWS_STS_FIPS_ENABLED` only their FIPS endpoints (`sts-fips.<region>` in
//! `aws`; GovCloud's regional endpoints are FIPS endpoints; China has none).
//! The caller ARN STS answers with must be of the endpoint's partition
//! (`arn::normalise`).
//!
//! **The queue.** At most `BRUTOR_AWS_STS_MAX_IN_FLIGHT` STS calls run at
//! once in this process. A call past that waits its turn (first come, first
//! served) in a queue of at most `BRUTOR_AWS_STS_MAX_QUEUED`, for at most
//! `BRUTOR_AWS_STS_QUEUE_TIMEOUT_MS`; a full queue or a wait that runs out is
//! refused as `token_service_unavailable`. `brutor_aws_sts_in_flight`,
//! `brutor_aws_sts_queued`, `brutor_aws_sts_queue_wait_seconds` and
//! `brutor_aws_sts_refused_total` say how it goes.

use crate::services::outbound_policy::PolicyClient;
use crate::services::tenant_limits::{Place, Places};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde::Deserialize;
use serde::de::{Deserializer, MapAccess, Visitor};

use super::exchange::Refusal;

/// The global STS endpoint's host (commercial partition, not FIPS).
const GLOBAL_STS_HOST: &str = "sts.amazonaws.com";
/// The one body accepted.
const BODY: &str = "Action=GetCallerIdentity&Version=2011-06-15";
/// The most header bytes (names and values) a request may carry.
const MAX_HEADER_BYTES: usize = 8 * 1024;
/// How far `X-Amz-Date` may be from the gateway's clock, either way.
pub const MAX_SKEW_S: i64 = 300;
/// The most STS calls in flight in this process, by default.
pub const DEFAULT_MAX_IN_FLIGHT: usize = 16;
/// The most STS calls waiting for a slot, by default.
pub const DEFAULT_MAX_QUEUED: usize = 64;
/// How long a call waits for a slot, by default.
pub const DEFAULT_QUEUE_TIMEOUT: Duration = Duration::from_millis(2_000);
/// The longest STS answer read.
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
/// How long an STS call may take.
const STS_TIMEOUT: Duration = Duration::from_secs(5);

/// Headers sent on to STS.
const FORWARDED: &[&str] = &[
    "authorization",
    "content-type",
    "host",
    "x-amz-date",
    "x-amz-security-token",
    "x-brutor-server-id",
];
/// Headers accepted and not sent on: the HTTP client sets its own.
const DROPPED: &[&str] = &["user-agent", "content-length"];

/// An AWS partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Partition {
    /// The commercial partition.
    Aws,
    /// AWS GovCloud (US).
    AwsUsGov,
    /// AWS China.
    AwsCn,
}

impl Partition {
    /// Every partition, once.
    pub const ALL: [Partition; 3] = [Partition::Aws, Partition::AwsUsGov, Partition::AwsCn];

    /// Its name, as ARNs and `BRUTOR_AWS_STS_PARTITIONS` spell it.
    pub fn name(self) -> &'static str {
        match self {
            Partition::Aws => "aws",
            Partition::AwsUsGov => "aws-us-gov",
            Partition::AwsCn => "aws-cn",
        }
    }

    /// The partition `name` names.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.name() == name)
    }

    /// The DNS suffix of its endpoints.
    fn dns_suffix(self) -> &'static str {
        match self {
            Partition::Aws | Partition::AwsUsGov => "amazonaws.com",
            Partition::AwsCn => "amazonaws.com.cn",
        }
    }

    /// The partition of a region, by its name.
    fn of_region(region: &str) -> Self {
        if region.starts_with("us-gov-") {
            Partition::AwsUsGov
        } else if region.starts_with("cn-") {
            Partition::AwsCn
        } else {
            Partition::Aws
        }
    }
}

/// What `BRUTOR_AWS_STS_PARTITIONS` accepts (its registry entry says the
/// same).
pub const PARTITIONS_ACCEPTED: &str = "comma-separated AWS partitions: aws, aws-us-gov, aws-cn";

/// The STS endpoints this gateway sends signed requests to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StsEndpoints {
    partitions: Vec<Partition>,
    fips: bool,
}

impl Default for StsEndpoints {
    /// The commercial partition, any endpoint.
    fn default() -> Self {
        Self::new(&[Partition::Aws], false)
    }
}

impl StsEndpoints {
    /// The endpoints of `partitions`; with `fips`, their FIPS endpoints only.
    pub fn new(partitions: &[Partition], fips: bool) -> Self {
        let mut partitions = partitions.to_vec();
        partitions.sort_unstable();
        partitions.dedup();
        Self { partitions, fips }
    }

    /// The endpoints `env` configures (`BRUTOR_AWS_STS_PARTITIONS`,
    /// `BRUTOR_AWS_STS_FIPS_ENABLED`). A name that is not a partition, an empty list,
    /// or FIPS with only partitions that have no FIPS endpoint refuses the
    /// start (`config::check`).
    pub fn from_env(env: &crate::env_registry::Env) -> Result<Self, crate::env_registry::EnvError> {
        use crate::env_vars::invalid;
        let mut partitions = Vec::new();
        for name in env.list(&crate::env_vars::BRUTOR_AWS_STS_PARTITIONS) {
            partitions.push(Partition::parse(&name).ok_or_else(|| {
                invalid(
                    &crate::env_vars::BRUTOR_AWS_STS_PARTITIONS,
                    PARTITIONS_ACCEPTED,
                )
            })?);
        }
        if partitions.is_empty() {
            return Err(invalid(
                &crate::env_vars::BRUTOR_AWS_STS_PARTITIONS,
                format!("{PARTITIONS_ACCEPTED} (at least one)"),
            ));
        }
        let fips = env.flag(&crate::env_vars::BRUTOR_AWS_STS_FIPS_ENABLED);
        if fips && partitions.iter().all(|p| *p == Partition::AwsCn) {
            return Err(invalid(
                &crate::env_vars::BRUTOR_AWS_STS_FIPS_ENABLED,
                "false when BRUTOR_AWS_STS_PARTITIONS is aws-cn alone: China has no FIPS endpoint",
            ));
        }
        Ok(Self::new(&partitions, fips))
    }

    /// The endpoints of this process. The start refused what cannot be read
    /// (`config::check`); should it be unreadable here anyway, no endpoint
    /// is accepted.
    pub fn of_process() -> Self {
        Self::from_env(&crate::env_vars::process()).unwrap_or(Self {
            partitions: Vec::new(),
            fips: true,
        })
    }

    /// The partitions accepted.
    pub fn partitions(&self) -> &[Partition] {
        &self.partitions
    }

    /// Whether only FIPS endpoints are accepted.
    pub fn fips(&self) -> bool {
        self.fips
    }

    /// The endpoint `host` names, when it is an STS endpoint this gateway
    /// accepts.
    fn accept(&self, host: &str) -> Option<Endpoint> {
        let endpoint = Endpoint::of_host(host)?;
        (self.partitions.contains(&endpoint.partition) && (endpoint.fips || !self.fips))
            .then_some(endpoint)
    }
}

/// An STS endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Endpoint {
    partition: Partition,
    fips: bool,
    /// `https://<host>/`, built from the parts that were checked.
    url: String,
}

impl Endpoint {
    /// The STS endpoint `host` is, by AWS's endpoint naming:
    /// `sts.amazonaws.com` (the commercial global endpoint),
    /// `sts.<region>.amazonaws.com`, `sts-fips.<region>.amazonaws.com` (the
    /// commercial FIPS endpoints), `sts.us-gov-<…>.amazonaws.com` (GovCloud,
    /// FIPS) and `sts.cn-<…>.amazonaws.com.cn` (China). `None` for any other
    /// host.
    fn of_host(host: &str) -> Option<Self> {
        if host == GLOBAL_STS_HOST {
            return Some(Self {
                partition: Partition::Aws,
                fips: false,
                url: format!("https://{GLOBAL_STS_HOST}/"),
            });
        }
        let captures = sts_host().captures(host)?;
        let service = captures.get(1)?.as_str();
        let region = crate::services::cloud_hosts::aws_region(captures.get(2)?.as_str()).ok()?;
        let suffix = captures.get(3)?.as_str();
        let partition = Partition::of_region(region);
        if suffix != partition.dns_suffix() {
            return None;
        }
        let fips = match (partition, service) {
            (Partition::Aws, "sts") => false,
            (Partition::Aws, "sts-fips") => true,
            // GovCloud's regional STS endpoints are its FIPS endpoints.
            (Partition::AwsUsGov, "sts") => true,
            (Partition::AwsCn, "sts") => false,
            _ => return None,
        };
        Some(Self {
            partition,
            fips,
            url: format!("https://{service}.{region}.{suffix}/"),
        })
    }
}

/// A signed request that passed the checks that need neither the database
/// nor the clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRequest {
    /// Where the request goes: built by the gateway from the checked parts of
    /// the host, never the caller's string.
    sts_url: String,
    /// The partition of the endpoint.
    partition: Partition,
    server_id: String,
    amz_date: i64,
    /// The headers sent on, by their names as signed (lower case).
    headers: Vec<(String, String)>,
}

impl SignedRequest {
    /// The `X-Brutor-Server-Id` value.
    pub fn server_id(&self) -> &str {
        &self.server_id
    }

    /// The STS URL the gateway sends the request to, built from the checked
    /// parts of the host.
    pub fn sts_url(&self) -> &str {
        &self.sts_url
    }

    /// The partition of the endpoint: the caller's ARN must be of it.
    pub fn partition(&self) -> Partition {
        self.partition
    }

    /// Whether `X-Amz-Date` is within [`MAX_SKEW_S`] of `now`.
    pub fn check_fresh(&self, now: i64) -> Result<(), Refusal> {
        if (now - self.amz_date).abs() <= MAX_SKEW_S {
            Ok(())
        } else {
            Err(Refusal::AwsRequestStale)
        }
    }
}

/// The request as the caller encoded it. Exactly these four members, each
/// once.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Encoded {
    method: String,
    url: String,
    headers: HeaderList,
    body: String,
}

/// The headers in the order given, every entry kept (a JSON object that
/// names a header twice is refused, not collapsed).
struct HeaderList(Vec<(String, String)>);

impl<'de> Deserialize<'de> for HeaderList {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Entries;
        impl<'de> Visitor<'de> for Entries {
            type Value = HeaderList;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object of header names to string values")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<HeaderList, A::Error> {
                let mut out = Vec::new();
                while let Some((name, value)) = map.next_entry::<String, String>()? {
                    out.push((name, value));
                }
                Ok(HeaderList(out))
            }
        }
        deserializer.deserialize_map(Entries)
    }
}

/// A regional STS host: the service label, the region, the DNS suffix.
fn sts_host() -> &'static regex_lite::Regex {
    static HOST: OnceLock<regex_lite::Regex> = OnceLock::new();
    HOST.get_or_init(|| {
        regex_lite::Regex::new(
            r"^(sts|sts-fips)\.([a-z]{2}(?:-gov)?-[a-z]+-[0-9]+)\.(amazonaws\.com|amazonaws\.com\.cn)$",
        )
        .expect("a valid pattern")
    })
}

/// Decode and check the subject token against this process's endpoints
/// ([`StsEndpoints::of_process`]): [`parse_for`].
pub fn parse(subject_token: &str) -> Result<SignedRequest, Refusal> {
    parse_for(subject_token, &StsEndpoints::of_process())
}

/// Decode and check the subject token: every check that needs neither the
/// database nor the clock, in their order; the first that fails is the
/// refusal. The STS endpoint must be one `endpoints` accepts.
pub fn parse_for(subject_token: &str, endpoints: &StsEndpoints) -> Result<SignedRequest, Refusal> {
    use Refusal::{
        AwsServerIdMissing, AwsServerIdNotSigned, AwsStsEndpointNotAllowed, AwsStsRequestInvalid,
    };
    // 1. Decodes, exactly four members, header names unique, bounded.
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(subject_token)
        .map_err(|_| AwsStsRequestInvalid)?;
    let encoded: Encoded = serde_json::from_slice(&bytes).map_err(|_| AwsStsRequestInvalid)?;
    let mut headers: Vec<(String, String)> = Vec::with_capacity(encoded.headers.0.len());
    let mut header_bytes = 0usize;
    for (name, value) in encoded.headers.0 {
        let name = name.to_ascii_lowercase();
        if headers.iter().any(|(n, _)| *n == name) {
            return Err(AwsStsRequestInvalid);
        }
        header_bytes = header_bytes.saturating_add(name.len() + value.len());
        headers.push((name, value));
    }
    if header_bytes > MAX_HEADER_BYTES {
        return Err(AwsStsRequestInvalid);
    }
    let header = |name: &str| {
        headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    };
    // 2. The one method and body.
    if encoded.method != "POST" || encoded.body != BODY {
        return Err(AwsStsRequestInvalid);
    }
    // 3. `https://<host>/`, the host an STS endpoint this gateway accepts
    //    (its partitions; with FIPS, only FIPS endpoints). Nothing but the
    //    host sits between the scheme and the final `/`, so a port, userinfo,
    //    path, query or fragment fails the host pattern or the shape.
    let host = encoded
        .url
        .strip_prefix("https://")
        .and_then(|rest| rest.strip_suffix('/'))
        .ok_or(AwsStsEndpointNotAllowed)?;
    let endpoint = endpoints.accept(host).ok_or(AwsStsEndpointNotAllowed)?;
    // 4. The Host header names the same host.
    if header("host") != Some(host) {
        return Err(AwsStsRequestInvalid);
    }
    // 5. Only the headers a signed GetCallerIdentity needs.
    if headers
        .iter()
        .any(|(n, _)| !FORWARDED.contains(&n.as_str()) && !DROPPED.contains(&n.as_str()))
    {
        return Err(AwsStsRequestInvalid);
    }
    // 6. A SigV4 authorization with its list of signed headers.
    let signed = header("authorization")
        .and_then(|a| a.strip_prefix("AWS4-HMAC-SHA256 "))
        .and_then(signed_headers)
        .ok_or(AwsStsRequestInvalid)?;
    // 7. The identity provider it is for.
    let server_id = header("x-brutor-server-id").ok_or(AwsServerIdMissing)?;
    // 8. Signed, with the host: STS verifies both, so neither can be changed.
    if !signed.iter().any(|h| h == "x-brutor-server-id") || !signed.iter().any(|h| h == "host") {
        return Err(AwsServerIdNotSigned);
    }
    let amz_date = header("x-amz-date")
        .and_then(amz_date)
        .ok_or(AwsStsRequestInvalid)?;
    let server_id = server_id.to_owned();
    headers.retain(|(n, _)| FORWARDED.contains(&n.as_str()));
    Ok(SignedRequest {
        sts_url: endpoint.url,
        partition: endpoint.partition,
        server_id,
        amz_date,
        headers,
    })
}

/// The `SignedHeaders` list of a SigV4 `Authorization` value (after the
/// algorithm), lower case.
fn signed_headers(params: &str) -> Option<Vec<String>> {
    params
        .split(',')
        .map(str::trim)
        .find_map(|p| p.strip_prefix("SignedHeaders="))
        .filter(|list| !list.is_empty())
        .map(|list| list.split(';').map(str::to_ascii_lowercase).collect())
}

/// `X-Amz-Date` (`20261118T120000Z`) as epoch seconds.
fn amz_date(value: &str) -> Option<i64> {
    jiff::civil::DateTime::strptime("%Y%m%dT%H%M%SZ", value)
        .ok()
        .and_then(brutor_time::UtcDateTime::from_naive)
        .map(|t| t.unix_seconds())
}

/// Who STS says signed the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerIdentity {
    pub arn: String,
    pub account: String,
    pub user_id: String,
}

/// Sends a checked request to STS.
#[async_trait::async_trait]
pub trait Sts: Send + Sync {
    /// STS's answer: the caller, [`Refusal::AwsStsRefused`] when STS refused
    /// the request, [`Refusal::Unavailable`] when it could not be asked or
    /// its answer could not be read.
    async fn get_caller_identity(&self, request: &SignedRequest)
    -> Result<CallerIdentity, Refusal>;
}

/// AWS STS over HTTPS.
pub struct HttpSts {
    /// Where requests go instead of the URL built from the host: a
    /// stand-in STS for tests. `None` in the gateway.
    base: Option<String>,
    admission: Arc<StsQueue>,
}

impl HttpSts {
    /// AWS STS itself, under this process's admission.
    pub fn aws() -> Self {
        Self {
            base: None,
            admission: StsQueue::process(),
        }
    }

    /// A stand-in STS at `base` (tests), under this process's admission.
    pub fn at(base: impl Into<String>) -> Self {
        Self {
            base: Some(base.into()),
            admission: StsQueue::process(),
        }
    }

    /// The queue its calls are admitted through.
    pub fn queue(&self) -> &StsQueue {
        &self.admission
    }

    /// A stand-in STS at `base` (tests), under an admission of its own.
    pub fn at_with(base: impl Into<String>, limits: StsLimits) -> Self {
        Self {
            base: Some(base.into()),
            admission: Arc::new(StsQueue::new(limits)),
        }
    }
}

/// The STS client: the outbound policy's, no redirects, bounded in time.
static CLIENT: PolicyClient = PolicyClient::new(
    crate::services::tenant_networks::Purpose::Models,
    |builder| {
        builder
            .redirect(reqwest::redirect::Policy::none())
            .timeout(STS_TIMEOUT)
    },
);

/// Build the STS client. The gateway calls this at start, and a client that
/// cannot be built refuses the start.
pub fn init_client() -> Result<(), reqwest::Error> {
    CLIENT.shared().map(drop)
}

fn client() -> Result<reqwest::Client, Refusal> {
    CLIENT.get().map_err(|e| {
        tracing::error!(error = %e, "the STS client could not be built");
        Refusal::Unavailable
    })
}

/// How many STS calls run at once, how many may wait, and for how long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StsLimits {
    pub max_in_flight: usize,
    pub max_queued: usize,
    pub queue_timeout: Duration,
}

impl Default for StsLimits {
    fn default() -> Self {
        Self {
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            max_queued: DEFAULT_MAX_QUEUED,
            queue_timeout: DEFAULT_QUEUE_TIMEOUT,
        }
    }
}

impl StsLimits {
    /// The limits `env` configures (`BRUTOR_AWS_STS_MAX_IN_FLIGHT`,
    /// `BRUTOR_AWS_STS_MAX_QUEUED`, `BRUTOR_AWS_STS_QUEUE_TIMEOUT_MS`). A
    /// value that is not a number, or 0 where 1 or more is needed, refuses
    /// the start (`config::check`).
    pub fn from_env(env: &crate::env_registry::Env) -> Result<Self, crate::env_registry::EnvError> {
        use crate::env_vars::positive;
        let max_in_flight = positive(env, &crate::env_vars::BRUTOR_AWS_STS_MAX_IN_FLIGHT)?;
        let max_queued = env.number(&crate::env_vars::BRUTOR_AWS_STS_MAX_QUEUED)?;
        let timeout_ms: u64 = positive(env, &crate::env_vars::BRUTOR_AWS_STS_QUEUE_TIMEOUT_MS)?;
        Ok(Self {
            max_in_flight,
            max_queued,
            queue_timeout: Duration::from_millis(timeout_ms),
        })
    }
}

/// What the STS settings of `env` are worth: the endpoints and the limits
/// (`config::check`).
pub fn check(env: &crate::env_registry::Env) -> Result<(), crate::env_registry::EnvError> {
    crate::env_vars::all_of([
        StsEndpoints::from_env(env).map(drop),
        StsLimits::from_env(env).map(drop),
    ])
}

/// The admission of STS calls: a bounded, first-come-first-served queue in
/// front of the in-flight slots.
pub struct StsQueue {
    slots: tokio::sync::Semaphore,
    queued: AtomicUsize,
    limits: StsLimits,
}

/// Why a call was not admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotAdmitted {
    /// The queue was full.
    QueueFull,
    /// The wait for a slot ran out.
    QueueTimeout,
}

impl NotAdmitted {
    fn reason(self) -> &'static str {
        match self {
            NotAdmitted::QueueFull => "queue_full",
            NotAdmitted::QueueTimeout => "queue_timeout",
        }
    }
}

impl StsQueue {
    pub fn new(limits: StsLimits) -> Self {
        Self {
            slots: tokio::sync::Semaphore::new(limits.max_in_flight),
            queued: AtomicUsize::new(0),
            limits,
        }
    }

    /// This process's admission, under the limits the start read.
    fn process() -> Arc<Self> {
        static PROCESS: OnceLock<Arc<StsQueue>> = OnceLock::new();
        PROCESS
            .get_or_init(|| {
                let limits = StsLimits::from_env(&crate::env_vars::process()).unwrap_or_default();
                Arc::new(StsQueue::new(limits))
            })
            .clone()
    }

    /// A slot: at once when one is free, else after waiting in the queue.
    pub async fn admit(&self) -> Result<tokio::sync::SemaphorePermit<'_>, NotAdmitted> {
        if let Ok(slot) = self.slots.try_acquire() {
            self.report();
            return Ok(slot);
        }
        // Join the queue, if there is room.
        let joined = self
            .queued
            .try_update(Ordering::AcqRel, Ordering::Acquire, |queued| {
                (queued < self.limits.max_queued).then_some(queued + 1)
            });
        if joined.is_err() {
            return Err(self.refuse(NotAdmitted::QueueFull));
        }
        self.report();
        let started = Instant::now();
        let waited = tokio::time::timeout(self.limits.queue_timeout, self.slots.acquire()).await;
        self.queued.fetch_sub(1, Ordering::AcqRel);
        metrics::histogram!("brutor_aws_sts_queue_wait_seconds")
            .record(started.elapsed().as_secs_f64());
        let outcome = match waited {
            Ok(Ok(slot)) => Ok(slot),
            // The semaphore is never closed; a closed one admits nothing.
            Ok(Err(_)) | Err(_) => Err(self.refuse(NotAdmitted::QueueTimeout)),
        };
        self.report();
        outcome
    }

    fn refuse(&self, why: NotAdmitted) -> NotAdmitted {
        metrics::counter!("brutor_aws_sts_refused_total", "reason" => why.reason()).increment(1);
        tracing::warn!(
            reason = why.reason(),
            max_in_flight = self.limits.max_in_flight,
            max_queued = self.limits.max_queued,
            "token exchange refused: STS admission"
        );
        why
    }

    fn report(&self) {
        metrics::gauge!("brutor_aws_sts_in_flight").set(self.in_flight() as f64);
        metrics::gauge!("brutor_aws_sts_queued").set(self.queued.load(Ordering::Acquire) as f64);
    }

    /// Calls waiting now.
    pub fn queued(&self) -> usize {
        self.queued.load(Ordering::Acquire)
    }

    /// Calls holding a slot now.
    pub fn in_flight(&self) -> usize {
        self.limits
            .max_in_flight
            .saturating_sub(self.slots.available_permits())
    }
}

/// The tenant's place among the calls of this process, where tenants are
/// strangers to each other: a quarter of what may be in flight, so one
/// tenant's signed requests, however many, are behind nobody else's.
pub async fn place_of(
    state: &crate::services::AppState,
    tenant_id: &str,
) -> Result<Option<Place>, Refusal> {
    static PLACES: OnceLock<Places> = OnceLock::new();
    if !state.tenant_limits.on() {
        return Ok(None);
    }
    let limits = StsQueue::process().limits;
    let places = PLACES.get_or_init(|| Places::new(limits.max_in_flight / 4));
    match places.enter(tenant_id, limits.queue_timeout).await {
        Some(place) => Ok(Some(place)),
        None => Err(Refusal::Unavailable),
    }
}

#[async_trait::async_trait]
impl Sts for HttpSts {
    async fn get_caller_identity(
        &self,
        request: &SignedRequest,
    ) -> Result<CallerIdentity, Refusal> {
        let slot = self
            .admission
            .admit()
            .await
            .map_err(|_| Refusal::Unavailable)?;
        let answer = self.call(request).await;
        drop(slot);
        self.admission.report();
        answer
    }
}

impl HttpSts {
    async fn call(&self, request: &SignedRequest) -> Result<CallerIdentity, Refusal> {
        let url = self
            .base
            .clone()
            .unwrap_or_else(|| request.sts_url().to_owned());
        let mut call = client()?
            .post(&url)
            .header(reqwest::header::ACCEPT, "application/json")
            .body(BODY);
        for (name, value) in &request.headers {
            // The client sets Host from the URL it built; it is the host
            // that was signed.
            if name != "host" {
                call = call.header(name.as_str(), value.as_str());
            }
        }
        let mut response = call.send().await.map_err(|e| {
            tracing::warn!(error = %e, "STS could not be reached");
            Refusal::Unavailable
        })?;
        let status = response.status();
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| {
            tracing::warn!(error = %e, "STS's answer could not be read");
            Refusal::Unavailable
        })? {
            if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
                tracing::warn!("STS's answer is over the size bound");
                return Err(Refusal::Unavailable);
            }
            body.extend_from_slice(&chunk);
        }
        if !status.is_success() {
            // STS's own error text is not relayed to the caller.
            tracing::info!(status = status.as_u16(), "STS refused a signed request");
            return Err(Refusal::AwsStsRefused);
        }
        caller_identity(&body).ok_or_else(|| {
            tracing::warn!("STS's answer is not a GetCallerIdentity result");
            Refusal::Unavailable
        })
    }
}

/// The caller in STS's JSON answer to `GetCallerIdentity`.
pub fn caller_identity(body: &[u8]) -> Option<CallerIdentity> {
    let answer: serde_json::Value = serde_json::from_slice(body).ok()?;
    let result = answer
        .get("GetCallerIdentityResponse")?
        .get("GetCallerIdentityResult")?;
    let text = |name: &str| result.get(name)?.as_str().map(str::to_owned);
    Some(CallerIdentity {
        arn: text("Arn")?,
        account: text("Account")?,
        user_id: text("UserId")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x_amz_date_is_read_as_epoch_seconds() {
        assert_eq!(amz_date("20261118T120000Z"), Some(1_795_003_200));
        assert_eq!(amz_date("20261118T120000"), None);
        assert_eq!(amz_date("2026-11-18T12:00:00Z"), None);
        assert_eq!(amz_date("20261318T120000Z"), None);
    }

    #[test]
    fn the_answer_is_read_from_its_documented_members() {
        let body = br#"{"GetCallerIdentityResponse":{"GetCallerIdentityResult":{"Account":"123456789012","Arn":"arn:aws:sts::123456789012:assumed-role/r/s","UserId":"AROA:s"},"ResponseMetadata":{"RequestId":"x"}}}"#;
        assert_eq!(
            caller_identity(body),
            Some(CallerIdentity {
                arn: "arn:aws:sts::123456789012:assumed-role/r/s".into(),
                account: "123456789012".into(),
                user_id: "AROA:s".into(),
            })
        );
        assert_eq!(caller_identity(b"<xml/>"), None);
        assert_eq!(
            caller_identity(br#"{"GetCallerIdentityResponse":{}}"#),
            None
        );
    }

    #[test]
    fn x_amz_date_is_fresh_up_to_300_seconds_either_side_and_stale_beyond() {
        let json = serde_json::json!({
            "method": "POST",
            "url": "https://sts.eu-west-1.amazonaws.com/",
            "headers": {
                "Authorization": "AWS4-HMAC-SHA256 Credential=AKIDFAKEFORTESTS/20261118/eu-west-1/sts/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-brutor-server-id, Signature=00",
                "Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
                "Host": "sts.eu-west-1.amazonaws.com",
                "X-Amz-Date": "20261118T120000Z",
                "X-Amz-Security-Token": "fake-session-token-for-tests-only",
                "X-Brutor-Server-Id": "brutor:t1:3fa9c2d1",
            },
            "body": "Action=GetCallerIdentity&Version=2011-06-15",
        });
        let token = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&json).expect("JSON"));
        let request = parse(&token).expect("a well-formed signed request");
        let signed_at = 1_795_003_200;
        for skew in [-MAX_SKEW_S, -1, 0, 1, MAX_SKEW_S] {
            assert_eq!(request.check_fresh(signed_at + skew), Ok(()), "{skew}");
        }
        for skew in [-MAX_SKEW_S - 1, MAX_SKEW_S + 1] {
            assert_eq!(
                request.check_fresh(signed_at + skew),
                Err(Refusal::AwsRequestStale),
                "{skew}"
            );
        }
    }

    #[test]
    fn a_header_named_twice_with_the_same_spelling_is_refused() {
        let json = r#"{"method":"POST","url":"https://sts.amazonaws.com/","headers":{"Host":"sts.amazonaws.com","Host":"sts.amazonaws.com"},"body":"Action=GetCallerIdentity&Version=2011-06-15"}"#;
        let token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json);
        assert_eq!(parse(&token), Err(Refusal::AwsStsRequestInvalid));
    }

    #[test]
    fn a_member_named_twice_is_refused() {
        let json = r#"{"method":"POST","method":"POST","url":"https://sts.amazonaws.com/","headers":{},"body":"Action=GetCallerIdentity&Version=2011-06-15"}"#;
        let token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json);
        assert_eq!(parse(&token), Err(Refusal::AwsStsRequestInvalid));
    }
}
