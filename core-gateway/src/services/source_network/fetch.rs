// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `--fetch-cloud-ip-ranges`: the operator's tool that downloads the cloud
//! providers' published IP range files, verifies them and installs them
//! where the gateway reads them (`BRUTOR_CLOUD_IP_RANGES_DIR`).
//!
//! ```text
//! brutor-gateway-core --fetch-cloud-ip-ranges <dir> [--providers aws,gcp,azure]
//!                     [--azure-file <path>] [--every <interval>]
//! ```
//!
//! * AWS and Google publish theirs at stable URLs (`cloud_hosts`), fetched
//!   through the outbound client (the outbound policy, the egress proxy and
//!   the installation's CA apply) with a 30 s timeout and a 64 MiB cap.
//!   Microsoft publishes the Azure Service Tags as a dated download, not at a
//!   stable URL: it is copied only from `--azure-file`.
//! * `--providers` names the sources the operator approves (default: `aws`
//!   and `gcp`, and `azure` with `--azure-file`). The files are the
//!   providers' own, under their terms; nothing is redistributed.
//! * **Only the pinned sources, over verified TLS**: the two URLs are
//!   constants (`cloud_hosts`), never an argument; the tool's client
//!   speaks HTTPS only (TLS 1.2 or later, the certificate verified against
//!   the installation's trust store), follows no redirect, and refuses an
//!   answer from any other URL than the one it asked.
//! * **Google's file has no integrity stamp** (no signature, no published
//!   hash, no documented serial): its structure is checked strictly
//!   ([`check_google_structure`]: the three top-level members and nothing
//!   else; each entry exactly one prefix of its family, canonical, its
//!   service `Google Cloud`, its scope a region name, no prefix twice), and
//!   its `creationTime` may never go back (nor stay with other content).
//! * **Verified before it is installed**, provider by provider: the
//!   download was over TLS from the published host; the file parses with
//!   the gateway's own loader and holds at least one prefix; its
//!   publication time is not in the future, and AWS's two stamps (`syncToken`,
//!   documented as the publication time in Unix seconds, and `createDate`)
//!   agree (Google documents neither of its stamps' formats, so its
//!   `creationTime` is read as the publication time and its `syncToken` only
//!   as the serial); and its
//!   publication serial (`syncToken`, Azure `changeNumber`) is not older
//!   than the installed file's, nor the same serial with other content (a
//!   replayed or tampered file is refused, and the installed one kept).
//!   None of the three providers signs its file or publishes its hash at a
//!   URL; the SHA-256 recorded in `PROVENANCE.json` is what the gateway
//!   checks the file against on every load. The provenance also keeps each
//!   installed file's publication time and prefix count, so the rollback
//!   and truncation refusals hold when the installed file itself is gone.
//! * Installed atomically: each file written to a temporary name, flushed and
//!   renamed into place, then `PROVENANCE.json` the same way. A provider that
//!   fails keeps its installed file and entry.
//! * Without `--every`, one run: exit 0 with a line per provider when the
//!   directory then loads at least one provider, 1 when it loads none, 2 on
//!   a usage error. With `--every <interval>` (`1h` to `7d`, e.g. `24h`),
//!   the scheduled refresh: a run now and one every interval until stopped,
//!   a failed run keeping what is installed. The gateway reloads the files
//!   within ten minutes and raises the range-age platform alert at `medium`
//!   once a file is older than 14 days and at `critical` past 25; past 30
//!   days a file is stale.
//!
//! The gateway never downloads them itself: the operator runs this, or the
//! package's refresher service runs it with `--every`.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use brutor_time::UtcDateTime;
use serde_json::Value;

use super::cloud_ranges::{
    self, MAX_FILE_BYTES, PROVENANCE_FILE, Provenance, ProvenanceEntry, Provider,
};

/// The flag that runs the tool instead of the gateway.
pub const FLAG: &str = "--fetch-cloud-ip-ranges";

/// A download's timeout.
pub const TIMEOUT: Duration = Duration::from_secs(30);

/// The shortest and longest scheduled interval.
pub const MIN_EVERY: Duration = Duration::from_secs(3600);
pub const MAX_EVERY: Duration = Duration::from_secs(7 * 24 * 3600);

/// How far a publication stamp may be ahead of the clock.
const FUTURE_SLACK_SECS: i64 = 24 * 3600;

/// How far a file's two publication stamps may disagree.
const STAMP_SLACK_SECS: i64 = 60;

/// The pinned URL a provider's file is downloaded from; `None`: it has none
/// (Azure is copied from the operator's file).
pub const fn pinned_url(provider: Provider) -> Option<&'static str> {
    match provider {
        Provider::Aws => Some(crate::services::cloud_hosts::AWS_IP_RANGES_URL),
        Provider::Gcp => Some(crate::services::cloud_hosts::GOOGLE_CLOUD_IP_RANGES_URL),
        Provider::Azure => None,
    }
}

/// The tool's HTTP client: the gateway's outbound client (its policy, its
/// egress proxy, the installation's trust store) restricted to HTTPS with
/// TLS 1.2 or later and no redirect.
pub fn tool_client() -> Result<reqwest::Client, String> {
    restricted(crate::services::outbound_policy::client_builder())
        .build()
        .map_err(|_| "the HTTP client cannot be built".to_string())
}

/// `builder` restricted as the tool's client is: HTTPS only, TLS 1.2 or
/// later, no redirect.
pub fn restricted(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    builder
        .https_only(true)
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .redirect(reqwest::redirect::Policy::none())
}

/// Every URL source of `plan` is its provider's pinned URL.
pub fn check_pinned(plan: &Plan) -> Result<(), String> {
    for (provider, origin) in &plan.sources {
        if let Origin::Url(url) = origin
            && pinned_url(*provider) != Some(url.as_str())
        {
            return Err(format!(
                "{} is downloaded only from its published URL",
                provider.as_str()
            ));
        }
    }
    Ok(())
}

/// The longest Google scope (a region name).
const GOOGLE_SCOPE_MAX: usize = 63;

/// Google's file, checked strictly: an object of exactly `syncToken` (a
/// string of 1 to 20 digits), `creationTime` (a time) and `prefixes` (a
/// non-empty array); each entry an object of exactly one of `ipv4Prefix` /
/// `ipv6Prefix` (a canonical CIDR of that family), `service` `Google Cloud`
/// and `scope` (a region name: lower-case letters, digits and `-`, starting
/// with a letter); no prefix listed twice. Google signs nothing, so a file
/// that differs in shape from what it publishes is refused, not guessed at.
pub fn check_google_structure(doc: &Value) -> Result<(), String> {
    let bad = |what: String| Err(format!("it is not shaped like Google's file ({what})"));
    let Some(object) = doc.as_object() else {
        return bad("not an object".into());
    };
    if let Some(extra) = object
        .keys()
        .find(|k| !["syncToken", "creationTime", "prefixes"].contains(&k.as_str()))
    {
        return bad(format!("an unknown member {extra:?}"));
    }
    match object.get("syncToken").and_then(Value::as_str) {
        Some(t) if (1..=20).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_digit()) => {}
        _ => return bad("syncToken is not a string of digits".into()),
    }
    if publication(Provider::Gcp, doc).ok().flatten().is_none() {
        return bad("creationTime is not a time".into());
    }
    let Some(entries) = object.get("prefixes").and_then(Value::as_array) else {
        return bad("prefixes is not an array".into());
    };
    if entries.is_empty() {
        return bad("prefixes is empty".into());
    }
    let mut seen = std::collections::HashSet::new();
    for (i, entry) in entries.iter().enumerate() {
        let Some(entry) = entry.as_object() else {
            return bad(format!("prefix {i} is not an object"));
        };
        if let Some(extra) = entry
            .keys()
            .find(|k| !["ipv4Prefix", "ipv6Prefix", "service", "scope"].contains(&k.as_str()))
        {
            return bad(format!("prefix {i} has an unknown member {extra:?}"));
        }
        let (cidr, v6) = match (entry.get("ipv4Prefix"), entry.get("ipv6Prefix")) {
            (Some(Value::String(c)), None) => (c, false),
            (None, Some(Value::String(c))) => (c, true),
            _ => {
                return bad(format!(
                    "prefix {i} is not exactly one ipv4Prefix or ipv6Prefix"
                ));
            }
        };
        if !canonical_cidr(cidr, v6) {
            return bad(format!("prefix {i} is not a canonical CIDR of its family"));
        }
        if !seen.insert(cidr.as_str()) {
            return bad(format!("prefix {i} is listed twice"));
        }
        if entry.get("service").and_then(Value::as_str) != Some("Google Cloud") {
            return bad(format!("prefix {i} is not a Google Cloud prefix"));
        }
        let scope_ok = entry.get("scope").and_then(Value::as_str).is_some_and(|s| {
            (1..=GOOGLE_SCOPE_MAX).contains(&s.len())
                && s.starts_with(|c: char| c.is_ascii_lowercase())
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        });
        if !scope_ok {
            return bad(format!("prefix {i} has no region name as its scope"));
        }
    }
    Ok(())
}

/// `text` is `<address>/<length>` of the family `v6`, its host bits zero.
fn canonical_cidr(text: &str, v6: bool) -> bool {
    let Some((address, length)) = text.split_once('/') else {
        return false;
    };
    let Ok(length) = length.parse::<u32>() else {
        return false;
    };
    match address.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(a)) if !v6 && length <= 32 => {
            let bits = u32::from(a);
            length == 32 || bits & (u32::MAX >> length) == 0
        }
        Ok(std::net::IpAddr::V6(a)) if v6 && length <= 128 => {
            let bits = u128::from(a);
            length == 128 || bits & (u128::MAX >> length) == 0
        }
        _ => false,
    }
}

/// Where a provider's file comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    Url(String),
    File(PathBuf),
}

impl Origin {
    fn describe(&self) -> String {
        match self {
            Origin::Url(url) => url.clone(),
            // A file's path is the operator's own; the provenance records it
            // as a local copy, never the path.
            Origin::File(_) => "file:operator-supplied".to_string(),
        }
    }
}

/// What a run fetches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub dir: PathBuf,
    pub sources: Vec<(Provider, Origin)>,
    pub every: Option<Duration>,
}

/// Parse the tool's arguments (after the binary name). `Ok(None)`: the
/// flag is absent, the binary is the gateway.
pub fn parse_args(args: &[String]) -> Result<Option<Plan>, String> {
    let Some(at) = args.iter().position(|a| a == FLAG) else {
        return Ok(None);
    };
    let mut dir: Option<PathBuf> = None;
    let mut providers: Option<Vec<Provider>> = None;
    let mut azure_file: Option<PathBuf> = None;
    let mut every: Option<Duration> = None;
    let mut rest = args
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != at)
        .map(|(_, a)| a);
    let first = args.get(at + 1);
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--providers" => {
                let list = rest.next().ok_or("--providers needs a list")?;
                let mut out = Vec::new();
                for name in list.split(',').map(str::trim).filter(|n| !n.is_empty()) {
                    let p = Provider::parse(name)
                        .ok_or_else(|| format!("unknown provider {name:?} (aws, gcp, azure)"))?;
                    if !out.contains(&p) {
                        out.push(p);
                    }
                }
                if out.is_empty() {
                    return Err("--providers names no provider".into());
                }
                providers = Some(out);
            }
            "--azure-file" => {
                azure_file = Some(PathBuf::from(
                    rest.next().ok_or("--azure-file needs a path")?,
                ))
            }
            "--every" => {
                every = Some(parse_interval(
                    rest.next().ok_or("--every needs an interval")?,
                )?)
            }
            other if Some(arg) == first && !other.starts_with("--") => {
                dir = Some(PathBuf::from(other))
            }
            other => return Err(format!("unexpected argument {other:?}")),
        }
    }
    let dir = dir.ok_or_else(|| format!("{FLAG} needs the directory to write"))?;
    let providers = providers.unwrap_or_else(|| {
        let mut p = vec![Provider::Aws, Provider::Gcp];
        if azure_file.is_some() {
            p.push(Provider::Azure);
        }
        p
    });
    let mut sources = Vec::new();
    for provider in Provider::ALL.into_iter().filter(|p| providers.contains(p)) {
        let origin = match provider {
            Provider::Aws => Origin::Url(crate::services::cloud_hosts::AWS_IP_RANGES_URL.to_string()),
            Provider::Gcp => Origin::Url(crate::services::cloud_hosts::GOOGLE_CLOUD_IP_RANGES_URL.to_string()),
            Provider::Azure => Origin::File(
                azure_file
                    .clone()
                    .ok_or("azure needs --azure-file: Microsoft publishes the Service Tags as a dated download, not at a stable URL")?,
            ),
        };
        sources.push((provider, origin));
    }
    if azure_file.is_some() && !providers.contains(&Provider::Azure) {
        return Err("--azure-file given but azure is not in --providers".into());
    }
    Ok(Some(Plan {
        dir,
        sources,
        every,
    }))
}

/// `90m`, `24h`, `7d` or whole seconds, from one hour to seven days.
pub fn parse_interval(text: &str) -> Result<Duration, String> {
    let text = text.trim();
    let (digits, unit) = match text.char_indices().find(|(_, c)| !c.is_ascii_digit()) {
        Some((i, _)) => text.split_at(i),
        None => (text, "s"),
    };
    let n: u64 = digits
        .parse()
        .map_err(|_| format!("{text:?} is not an interval"))?;
    let secs = match unit {
        "s" => Some(n),
        "m" => n.checked_mul(60),
        "h" => n.checked_mul(3600),
        "d" => n.checked_mul(86_400),
        _ => None,
    }
    .ok_or_else(|| format!("{text:?} is not an interval (90m, 24h, 7d)"))?;
    let every = Duration::from_secs(secs);
    if !(MIN_EVERY..=MAX_EVERY).contains(&every) {
        return Err("the interval is between 1h and 7d".into());
    }
    Ok(every)
}

/// What happened to one provider in a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// A new publication was installed.
    Installed {
        prefixes: usize,
        serial: Option<u64>,
    },
    /// The download is the installed file; its fetch time was renewed.
    Unchanged { prefixes: usize },
    /// Refused or failed: the installed file (if any) is kept.
    Kept { reason: String },
}

/// The publication time a provider's file states, when it states one, and
/// whether its stamps agree. `Err`: they disagree.
fn publication(provider: Provider, doc: &Value) -> Result<Option<UtcDateTime>, String> {
    let token = |scale: i64| {
        let raw = doc.get("syncToken")?;
        let n: i64 = match raw {
            Value::String(s) => s.trim().parse().ok()?,
            Value::Number(n) => n.as_i64()?,
            _ => return None,
        };
        UtcDateTime::from_unix(n / scale, ((n % scale) * (1_000_000_000 / scale)) as u32)
    };
    let (by_token, by_date) = match provider {
        Provider::Aws => (
            token(1),
            doc.get("createDate")
                .and_then(Value::as_str)
                .and_then(|d| jiff::civil::DateTime::strptime("%Y-%m-%d-%H-%M-%S", d).ok())
                .and_then(UtcDateTime::from_naive),
        ),
        Provider::Gcp => (
            None,
            doc.get("creationTime")
                .and_then(Value::as_str)
                .and_then(|d| {
                    UtcDateTime::parse_rfc3339(d).ok().or_else(|| {
                        jiff::civil::DateTime::strptime("%Y-%m-%dT%H:%M:%S%.f", d)
                            .ok()
                            .and_then(UtcDateTime::from_naive)
                    })
                }),
        ),
        Provider::Azure => (None, None),
    };
    match (by_token, by_date) {
        (Some(a), Some(b)) if (a - b).as_secs().abs() > STAMP_SLACK_SECS => {
            Err("its publication stamps disagree".into())
        }
        (a, b) => Ok(a.or(b)),
    }
}

/// Verify a downloaded file against what is installed. Returns the parsed
/// file, or why it is refused.
pub fn verify(
    provider: Provider,
    bytes: &[u8],
    installed: Option<(&ProvenanceEntry, Option<&[u8]>)>,
    now: UtcDateTime,
) -> Result<cloud_ranges::ParsedFile, String> {
    let parsed =
        cloud_ranges::parse(provider, bytes).map_err(|e| format!("it does not parse ({e})"))?;
    if parsed.prefixes.is_empty() {
        return Err("it holds no prefix".into());
    }
    let doc: Value = serde_json::from_slice(bytes).map_err(|_| "it is not JSON".to_string())?;
    if provider == Provider::Gcp {
        check_google_structure(&doc)?;
    }
    let published = publication(provider, &doc)?;
    if let Some(at) = published
        && (at - now).as_secs() > FUTURE_SLACK_SECS
    {
        return Err("it is stamped in the future".into());
    }
    if let Some((entry, on_disk)) = installed {
        let same = cloud_ranges::sha256_hex(bytes) == entry.sha256;
        // The installed publication: its time and prefix count as the
        // provenance recorded them, else as the installed file (while it is
        // still the one the provenance names) states them. An older
        // publication time is a rollback, the same time with other content a
        // tampered file, and fewer than half its prefixes a truncated or
        // wrong file.
        let previous = on_disk
            .filter(|old| cloud_ranges::sha256_hex(old) == entry.sha256)
            .and_then(|old| {
                let parsed = cloud_ranges::parse(provider, old).ok()?;
                let time = serde_json::from_slice::<Value>(old)
                    .ok()
                    .and_then(|d| publication(provider, &d).ok().flatten());
                Some((time, parsed.distinct_prefixes()))
            });
        let previous_time = entry
            .published_at
            .or_else(|| previous.and_then(|(time, _)| time));
        let previous_count = entry.prefixes.or_else(|| previous.map(|(_, n)| n));
        if let (Some(new), Some(old)) = (published, previous_time) {
            if new < old {
                return Err(format!(
                    "it was published ({}) before the installed file ({})",
                    new.to_rfc3339_opts(brutor_time::SecondsFormat::Secs, true),
                    old.to_rfc3339_opts(brutor_time::SecondsFormat::Secs, true)
                ));
            }
            if new == old && !same {
                return Err(
                    "it carries the installed publication's time with other content".into(),
                );
            }
        }
        if let Some(old_count) = previous_count {
            let new_count = parsed.distinct_prefixes();
            if new_count * 2 < old_count {
                return Err(format!(
                    "it holds {new_count} prefixes, fewer than half of the installed file's {old_count}"
                ));
            }
        }
        match (parsed.serial, entry.serial) {
            (Some(new), Some(old)) if new < old => {
                return Err(format!(
                    "it is an older publication ({new}) than the installed one ({old})"
                ));
            }
            (Some(new), Some(old)) if new == old && !same => {
                return Err(
                    "it carries the installed publication's serial with other content".into(),
                );
            }
            _ => {}
        }
    }
    Ok(parsed)
}

/// Download `url` with `client`: status 200, at most [`MAX_FILE_BYTES`].
pub async fn download(client: &reqwest::Client, url: &str) -> Result<Vec<u8>, String> {
    let mut response = client
        .get(url)
        .timeout(TIMEOUT)
        .send()
        .await
        .map_err(|e| format!("the download failed ({})", e.without_url()))?;
    // The answer is the asked URL's: no redirect landed it elsewhere.
    if response.url().as_str() != url {
        return Err("the answer came from another URL than the published one".into());
    }
    if response.status() != reqwest::StatusCode::OK {
        return Err(format!(
            "the server answered {}",
            response.status().as_u16()
        ));
    }
    if response
        .content_length()
        .is_some_and(|n| n > MAX_FILE_BYTES)
    {
        return Err("it is larger than 64 MiB".into());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("the download failed ({})", e.without_url()))?
    {
        if (bytes.len() + chunk.len()) as u64 > MAX_FILE_BYTES {
            return Err("it is larger than 64 MiB".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn read_provenance(dir: &Path) -> Provenance {
    cloud_ranges::read_capped(&dir.join(PROVENANCE_FILE))
        .ok()
        .and_then(|b| Provenance::parse(&b).ok())
        .unwrap_or_default()
}

/// The prefix of the temporary files a run writes in the directory.
const TEMP_PREFIX: &str = ".fetch-";

/// The lock file one run holds for its whole write.
const LOCK_FILE: &str = ".fetch.lock";

/// A temporary file older than this is a run that died: removed.
const TEMP_MAX_AGE: Duration = Duration::from_secs(3600);

/// Readable by the gateway, which runs as another user: 0644 whatever the
/// umask.
#[cfg(unix)]
fn readable_by_all(file: &std::fs::File, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(std::fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn readable_by_all(_file: &std::fs::File, _mode: u32) -> std::io::Result<()> {
    Ok(())
}

/// Write `bytes` to `dir/name` atomically: a temporary file in the same
/// directory (the directory may be a mount point, which cannot itself be
/// replaced), mode 0644, flushed, then renamed over the name.
fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = dir.join(format!(
        "{TEMP_PREFIX}{}-{}-{name}",
        std::process::id(),
        UtcDateTime::now().unix_nanos().unwrap_or_default()
    ));
    let result = (|| {
        let mut file = std::fs::File::create(&tmp)?;
        readable_by_all(&file, 0o644)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&tmp, dir.join(name))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn sync_dir(dir: &Path) {
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
}

/// One run: fetch, verify and install every source of `plan`, then write
/// the provenance. `client` downloads the URL sources.
pub async fn run_once(
    plan: &Plan,
    client: &reqwest::Client,
    now: UtcDateTime,
) -> Result<BTreeMap<Provider, Outcome>, String> {
    let created = !plan.dir.exists();
    std::fs::create_dir_all(&plan.dir)
        .map_err(|e| format!("the directory cannot be created ({})", e.kind()))?;
    if created && let Ok(dir) = std::fs::File::open(&plan.dir) {
        let _ = readable_by_all(&dir, 0o755);
    }
    // One writer at a time: a second run (an init container beside a
    // scheduled one, on a shared volume) waits for the first.
    let lock = std::fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(plan.dir.join(LOCK_FILE))
        .map_err(|e| format!("the lock file cannot be opened ({})", e.kind()))?;
    let lock = tokio::task::spawn_blocking(move || lock.lock().map(|()| lock))
        .await
        .map_err(|_| "the lock could not be taken".to_string())?
        .map_err(|e| format!("the lock could not be taken ({})", e.kind()))?;
    remove_stale_temporaries(&plan.dir);
    let result = install_all(plan, client, now).await;
    drop(lock);
    result
}

/// Remove temporary files a run that died left behind.
fn remove_stale_temporaries(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let stale = entry.file_name().to_string_lossy().starts_with(TEMP_PREFIX)
            && entry
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age > TEMP_MAX_AGE);
        if stale {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

async fn install_all(
    plan: &Plan,
    client: &reqwest::Client,
    now: UtcDateTime,
) -> Result<BTreeMap<Provider, Outcome>, String> {
    let mut provenance = read_provenance(&plan.dir);
    let mut outcomes = BTreeMap::new();
    for (provider, origin) in &plan.sources {
        let bytes = match origin {
            Origin::Url(url) => download(client, url).await,
            Origin::File(path) => cloud_ranges::read_capped(path).map_err(|r| match r {
                "too_large" => "it is larger than 64 MiB".to_string(),
                _ => "the file cannot be read".to_string(),
            }),
        };
        let installed = provenance.entry(*provider).cloned();
        let on_disk = installed
            .as_ref()
            .and_then(|_| cloud_ranges::read_capped(&plan.dir.join(provider.file_name())).ok());
        let outcome = match bytes.and_then(|b| {
            verify(
                *provider,
                &b,
                installed.as_ref().map(|e| (e, on_disk.as_deref())),
                now,
            )
            .map(|p| (b, p))
        }) {
            Err(reason) => Outcome::Kept { reason },
            Ok((bytes, parsed)) => {
                let sha256 = cloud_ranges::sha256_hex(&bytes);
                let unchanged = installed.as_ref().is_some_and(|e| e.sha256 == sha256)
                    && cloud_ranges::read_capped(&plan.dir.join(provider.file_name()))
                        .is_ok_and(|on_disk| on_disk == bytes);
                let written = if unchanged {
                    Ok(())
                } else {
                    write_atomic(&plan.dir, provider.file_name(), &bytes)
                };
                match written {
                    Err(e) => Outcome::Kept {
                        reason: format!("it could not be written ({})", e.kind()),
                    },
                    Ok(()) => {
                        provenance.files.retain(|e| e.provider != *provider);
                        provenance.files.push(ProvenanceEntry {
                            provider: *provider,
                            file: provider.file_name().to_string(),
                            source_url: origin.describe(),
                            fetched_at: now,
                            sha256,
                            serial: parsed.serial,
                            published_at: serde_json::from_slice::<Value>(&bytes)
                                .ok()
                                .and_then(|d| publication(*provider, &d).ok().flatten()),
                            prefixes: Some(parsed.distinct_prefixes()),
                        });
                        let prefixes = parsed.distinct_prefixes();
                        if unchanged {
                            Outcome::Unchanged { prefixes }
                        } else {
                            Outcome::Installed {
                                prefixes,
                                serial: parsed.serial,
                            }
                        }
                    }
                }
            }
        };
        outcomes.insert(*provider, outcome);
    }
    provenance.files.sort_by_key(|e| e.provider);
    let text = serde_json::to_vec_pretty(&provenance).map_err(|e| e.to_string())?;
    sync_dir(&plan.dir);
    write_atomic(&plan.dir, PROVENANCE_FILE, &text)
        .map_err(|e| format!("{PROVENANCE_FILE} could not be written ({})", e.kind()))?;
    sync_dir(&plan.dir);
    Ok(outcomes)
}

fn summary(outcomes: &BTreeMap<Provider, Outcome>) -> String {
    outcomes
        .iter()
        .map(|(p, o)| match o {
            Outcome::Installed { prefixes, serial } => format!(
                "{}: installed, {prefixes} prefixes{}",
                p.as_str(),
                serial
                    .map(|s| format!(", publication {s}"))
                    .unwrap_or_default()
            ),
            Outcome::Unchanged { prefixes } => {
                format!("{}: unchanged, {prefixes} prefixes", p.as_str())
            }
            Outcome::Kept { reason } => format!(
                "{}: not installed: {reason}; the installed file is kept",
                p.as_str()
            ),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// How many providers the directory loads now.
fn loadable(dir: &Path) -> usize {
    cloud_ranges::load(dir, UtcDateTime::now())
        .1
        .providers
        .iter()
        .filter(|p| p.loaded)
        .count()
}

/// Run the tool from the process arguments, when the flag is present:
/// `Some(exit code)`. The gateway is not started.
pub async fn main_from_args() -> Option<i32> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let plan = match parse_args(&args) {
        Ok(None) => return None,
        Ok(Some(plan)) => plan,
        Err(usage) => {
            eprintln!("{FLAG}: {usage}");
            return Some(2);
        }
    };
    Some(run_tool(plan).await)
}

async fn run_tool(plan: Plan) -> i32 {
    // The outbound settings (egress proxy, extra CA) are the gateway's.
    if let Err(e) = crate::env_vars::load_partial() {
        eprintln!("{FLAG}: {e}");
        return 2;
    }
    if let Err(e) = crate::services::outbound_policy::start_egress() {
        eprintln!("{FLAG}: {e}");
        return 2;
    }
    if let Err(e) = check_pinned(&plan) {
        eprintln!("{FLAG}: {e}");
        return 2;
    }
    let client = match tool_client() {
        Ok(client) => client,
        Err(e) => {
            eprintln!("{FLAG}: {e}");
            return 1;
        }
    };
    println!(
        "Downloading the published IP range files of: {}. They are the providers' own files, \
         under their terms.",
        plan.sources
            .iter()
            .map(|(p, _)| p.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );
    let Some(every) = plan.every else {
        return match run_once(&plan, &client, UtcDateTime::now()).await {
            Err(e) => {
                eprintln!("{FLAG}: {e}");
                1
            }
            Ok(outcomes) => {
                println!("{}", summary(&outcomes));
                if loadable(&plan.dir) == 0 { 1 } else { 0 }
            }
        };
    };
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => return 0,
            _ = terminate() => return 0,
            _ = tick.tick() => match run_once(&plan, &client, UtcDateTime::now()).await {
                Ok(outcomes) => println!("{}", summary(&outcomes)),
                Err(e) => eprintln!("{FLAG}: {e}; the installed files are kept"),
            },
        }
    }
}

#[cfg(unix)]
async fn terminate() {
    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(mut s) => {
            s.recv().await;
        }
        Err(_) => std::future::pending().await,
    }
}

#[cfg(not(unix))]
async fn terminate() {
    std::future::pending().await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_gateway_is_started_without_the_flag() {
        assert_eq!(parse_args(&args(&["--print-env"])), Ok(None));
    }

    #[test]
    fn the_default_sources_are_aws_and_google() {
        let plan = parse_args(&args(&[FLAG, "/tmp/r"])).unwrap().unwrap();
        let providers: Vec<_> = plan.sources.iter().map(|(p, _)| *p).collect();
        assert_eq!(providers, [Provider::Aws, Provider::Gcp]);
        assert_eq!(plan.every, None);
        let plan = parse_args(&args(&[
            FLAG,
            "/tmp/r",
            "--azure-file",
            "/x.json",
            "--every",
            "24h",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(plan.sources.len(), 3);
        assert_eq!(plan.every, Some(Duration::from_secs(86_400)));
    }

    #[test]
    fn usage_errors() {
        assert!(parse_args(&args(&[FLAG])).is_err());
        assert!(parse_args(&args(&[FLAG, "/d", "--providers", "azure"])).is_err());
        assert!(
            parse_args(&args(&[
                FLAG,
                "/d",
                "--providers",
                "aws",
                "--azure-file",
                "/x"
            ]))
            .is_err()
        );
        assert!(parse_args(&args(&[FLAG, "/d", "--providers", "oracle"])).is_err());
        assert!(parse_args(&args(&[FLAG, "/d", "--every", "5m"])).is_err());
        assert!(parse_args(&args(&[FLAG, "/d", "--every", "8d"])).is_err());
        assert!(parse_args(&args(&[FLAG, "/d", "extra"])).is_err());
    }

    #[test]
    fn intervals() {
        assert_eq!(parse_interval("90m"), Ok(Duration::from_secs(5400)));
        assert_eq!(parse_interval("7d"), Ok(MAX_EVERY));
        assert_eq!(parse_interval("3600"), Ok(MIN_EVERY));
        assert!(parse_interval("1w").is_err());
        assert!(parse_interval("99999999999999999999d").is_err());
    }

    fn aws(token: u64, date: &str) -> Vec<u8> {
        serde_json::json!({"syncToken": token.to_string(), "createDate": date,
            "prefixes": [{"ip_prefix": "198.51.100.0/24", "region": "eu-west-1", "service": "AMAZON"}],
            "ipv6_prefixes": []})
        .to_string()
        .into_bytes()
    }

    fn entry(sha: &str, serial: u64) -> ProvenanceEntry {
        ProvenanceEntry {
            provider: Provider::Aws,
            file: Provider::Aws.file_name().into(),
            source_url: "x".into(),
            fetched_at: UtcDateTime::now(),
            sha256: sha.into(),
            serial: Some(serial),
            published_at: None,
            prefixes: None,
        }
    }

    #[test]
    fn a_file_is_verified_before_it_is_installed() {
        let now = UtcDateTime::parse_rfc3339("2026-11-23T00:00:00Z").unwrap();
        // 2026-11-20T00:00:00Z
        let good = aws(1_795_132_800, "2026-11-20-00-00-00");
        assert!(verify(Provider::Aws, &good, None, now).is_ok());
        // Stamps that disagree.
        assert!(
            verify(
                Provider::Aws,
                &aws(1_795_132_800, "2026-11-21-00-00-00"),
                None,
                now
            )
            .is_err()
        );
        // From the future.
        assert!(
            verify(
                Provider::Aws,
                &aws(1_795_996_800, "2026-11-30-00-00-00"),
                None,
                now
            )
            .is_err()
        );
        // An older publication than the installed one.
        assert!(
            verify(
                Provider::Aws,
                &good,
                Some((&entry(&"0".repeat(64), 1_795_132_801), None)),
                now
            )
            .is_err()
        );
        // The installed serial with other content.
        assert!(
            verify(
                Provider::Aws,
                &good,
                Some((&entry(&"0".repeat(64), 1_795_132_800), None)),
                now
            )
            .is_err()
        );
        // The installed serial with the installed content: fine (unchanged).
        let sha = cloud_ranges::sha256_hex(&good);
        assert!(
            verify(
                Provider::Aws,
                &good,
                Some((&entry(&sha, 1_795_132_800), Some(&good))),
                now
            )
            .is_ok()
        );
        // Published before the installed file (whose serial the provenance
        // does not hold): a rollback.
        let newer = aws(1_795_219_200, "2026-11-21-00-00-00");
        let mut no_serial = entry(&cloud_ranges::sha256_hex(&newer), 0);
        no_serial.serial = None;
        assert!(verify(Provider::Aws, &good, Some((&no_serial, Some(&newer))), now).is_err());
        // Fewer than half the installed file's prefixes.
        let mut big: Value = serde_json::from_slice(&newer).unwrap();
        big["prefixes"] = serde_json::json!([
            {"ip_prefix": "198.51.100.0/24", "region": "a"},
            {"ip_prefix": "198.51.101.0/24", "region": "a"},
            {"ip_prefix": "198.51.102.0/24", "region": "a"}
        ]);
        let big = big.to_string().into_bytes();
        let mut installed = entry(&cloud_ranges::sha256_hex(&big), 1_795_132_700);
        installed.serial = Some(1_795_132_700);
        let small = aws(1_795_305_600, "2026-11-22-00-00-00");
        let mut big_older: Value = serde_json::from_slice(&big).unwrap();
        big_older["syncToken"] = Value::from("1795132700");
        big_older["createDate"] = Value::from("2026-11-19-23-58-20");
        let big_older = big_older.to_string().into_bytes();
        installed.sha256 = cloud_ranges::sha256_hex(&big_older);
        let refused = verify(
            Provider::Aws,
            &small,
            Some((&installed, Some(&big_older))),
            now,
        );
        assert!(
            refused
                .as_ref()
                .is_err_and(|e| e.contains("fewer than half")),
            "{refused:?}"
        );
        // No prefix.
        let empty = serde_json::json!({"syncToken": "1", "prefixes": []}).to_string();
        assert!(verify(Provider::Aws, empty.as_bytes(), None, now).is_err());
    }

    #[test]
    fn google_is_published_at_its_creation_time() {
        // Google documents neither stamp's format: the creation time is the
        // publication time, the sync token only a serial.
        let doc = serde_json::json!({"syncToken": "1795132800123", "creationTime": "2026-11-20T00:00:00.123456"});
        let at = publication(Provider::Gcp, &doc).unwrap().unwrap();
        assert_eq!(at.unix_seconds(), 1_795_132_800);
        let other =
            serde_json::json!({"syncToken": "42", "creationTime": "2026-11-19T00:00:00.000000"});
        assert_eq!(
            publication(Provider::Gcp, &other)
                .unwrap()
                .unwrap()
                .unix_seconds(),
            1_795_046_400
        );
    }

    fn google(sync: &str, created: &str, prefixes: Value) -> Value {
        serde_json::json!({"syncToken": sync, "creationTime": created, "prefixes": prefixes})
    }

    fn gcp_prefix(cidr: &str, scope: &str) -> Value {
        let key = if cidr.contains(':') {
            "ipv6Prefix"
        } else {
            "ipv4Prefix"
        };
        serde_json::json!({key: cidr, "service": "Google Cloud", "scope": scope})
    }

    fn base_google() -> Value {
        google(
            "1795132800000",
            "2026-11-20T00:00:00.000000",
            serde_json::json!([
                gcp_prefix("198.51.100.0/24", "europe-west1"),
                gcp_prefix("2001:db8:b000::/36", "asia-east1"),
            ]),
        )
    }

    #[test]
    fn google_s_file_is_checked_strictly() {
        assert_eq!(check_google_structure(&base_google()), Ok(()));
        let refused = |edit: &dyn Fn(&mut Value), why: &str| {
            let mut doc = base_google();
            edit(&mut doc);
            let got = check_google_structure(&doc);
            assert!(
                got.as_ref().is_err_and(|e| e.contains(why)),
                "{why}: {got:?}"
            );
            // The whole verification refuses it too.
            let now = UtcDateTime::parse_rfc3339("2026-11-23T00:00:00Z").unwrap();
            assert!(
                verify(Provider::Gcp, doc.to_string().as_bytes(), None, now).is_err(),
                "{why}"
            );
        };
        refused(&|d| d["etag"] = Value::from("x"), "unknown member \"etag\"");
        refused(
            &|d| d["syncToken"] = Value::from(1_795_132_800_000_u64),
            "syncToken",
        );
        refused(&|d| d["syncToken"] = Value::from("17x"), "syncToken");
        refused(&|d| d["syncToken"] = Value::from(""), "syncToken");
        refused(
            &|d| {
                d.as_object_mut().unwrap().remove("creationTime");
            },
            "creationTime",
        );
        refused(
            &|d| d["creationTime"] = Value::from("yesterday"),
            "creationTime",
        );
        refused(&|d| d["prefixes"] = serde_json::json!([]), "empty");
        refused(&|d| d["prefixes"] = serde_json::json!({}), "not an array");
        refused(
            &|d| d["prefixes"][0] = Value::from("198.51.100.0/24"),
            "not an object",
        );
        refused(
            &|d| d["prefixes"][0]["ipv6Prefix"] = Value::from("2001:db8::/32"),
            "exactly one",
        );
        refused(
            &|d| {
                d["prefixes"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("ipv4Prefix");
            },
            "exactly one",
        );
        refused(
            &|d| d["prefixes"][0]["ipv4Prefix"] = Value::from(24),
            "exactly one",
        );
        refused(
            &|d| d["prefixes"][0]["ipv4Prefix"] = Value::from("2001:db8::/32"),
            "canonical",
        );
        refused(
            &|d| d["prefixes"][1]["ipv6Prefix"] = Value::from("198.51.100.0/24"),
            "canonical",
        );
        refused(
            &|d| d["prefixes"][0]["ipv4Prefix"] = Value::from("198.51.100.1/24"),
            "canonical",
        );
        refused(
            &|d| d["prefixes"][0]["ipv4Prefix"] = Value::from("198.51.100.0/33"),
            "canonical",
        );
        refused(
            &|d| d["prefixes"][0]["ipv4Prefix"] = Value::from("198.51.100.0"),
            "canonical",
        );
        refused(
            &|d| d["prefixes"][1]["ipv6Prefix"] = Value::from("2001:db8:b000::1/36"),
            "canonical",
        );
        refused(
            &|d| d["prefixes"][0]["service"] = Value::from("Google"),
            "Google Cloud prefix",
        );
        refused(
            &|d| {
                d["prefixes"][0].as_object_mut().unwrap().remove("service");
            },
            "Google Cloud prefix",
        );
        refused(
            &|d| d["prefixes"][0]["scope"] = Value::from("Europe-West1"),
            "region name",
        );
        refused(
            &|d| d["prefixes"][0]["scope"] = Value::from(""),
            "region name",
        );
        refused(
            &|d| d["prefixes"][0]["scope"] = Value::from("1europe"),
            "region name",
        );
        refused(
            &|d| d["prefixes"][0]["scope"] = Value::from("a".repeat(64)),
            "region name",
        );
        refused(
            &|d| d["prefixes"][0]["scope"] = Value::from("eu west"),
            "region name",
        );
        refused(
            &|d| d["prefixes"][0]["region"] = Value::from("x"),
            "unknown member \"region\"",
        );
        refused(
            &|d| {
                let first = d["prefixes"][0].clone();
                d["prefixes"].as_array_mut().unwrap().push(first);
            },
            "listed twice",
        );
        // A host route is canonical.
        let mut doc = base_google();
        doc["prefixes"][0]["ipv4Prefix"] = Value::from("198.51.100.7/32");
        assert_eq!(check_google_structure(&doc), Ok(()));
    }

    #[test]
    fn google_s_creation_time_never_goes_back() {
        let now = UtcDateTime::parse_rfc3339("2026-11-23T00:00:00Z").unwrap();
        let installed_doc = base_google();
        let installed = installed_doc.to_string().into_bytes();
        let sha = cloud_ranges::sha256_hex(&installed);
        let mut entry = entry(&sha, 1_795_132_800_000);
        entry.serial = None;
        entry.published_at = Some("2026-11-20T00:00:00Z".parse().unwrap());
        entry.prefixes = Some(2);

        // An older creation time, even with a larger serial: a rollback,
        // refused with the installed file present and with it gone (the
        // provenance keeps the time).
        let mut older = base_google();
        older["creationTime"] = Value::from("2026-11-19T00:00:00.000000");
        older["syncToken"] = Value::from("1795999999999");
        let older = older.to_string().into_bytes();
        for on_disk in [Some(installed.as_slice()), None] {
            let got = verify(Provider::Gcp, &older, Some((&entry, on_disk)), now);
            assert!(
                got.as_ref()
                    .is_err_and(|e| e.contains("before the installed")),
                "{got:?}"
            );
        }
        // The same creation time with other content: tampered.
        let mut same_time = base_google();
        same_time["prefixes"][0]["scope"] = Value::from("europe-west9");
        let same_time = same_time.to_string().into_bytes();
        let got = verify(Provider::Gcp, &same_time, Some((&entry, None)), now);
        assert!(
            got.as_ref()
                .is_err_and(|e| e.contains("time with other content")),
            "{got:?}"
        );
        // The same file again: fine (unchanged).
        assert!(
            verify(
                Provider::Gcp,
                &installed,
                Some((&entry, Some(&installed))),
                now
            )
            .is_ok()
        );
        // A newer one: fine.
        let mut newer = base_google();
        newer["creationTime"] = Value::from("2026-11-21T00:00:00.000000");
        assert!(
            verify(
                Provider::Gcp,
                newer.to_string().as_bytes(),
                Some((&entry, None)),
                now
            )
            .is_ok()
        );
        // Without the recorded time, the installed file's own is read.
        let mut no_time = entry.clone();
        no_time.published_at = None;
        let got = verify(
            Provider::Gcp,
            &older,
            Some((&no_time, Some(&installed))),
            now,
        );
        assert!(got.is_err(), "{got:?}");
    }

    #[test]
    fn a_truncated_file_is_refused_against_the_recorded_count() {
        let now = UtcDateTime::parse_rfc3339("2026-11-23T00:00:00Z").unwrap();
        let mut newer = base_google();
        newer["creationTime"] = Value::from("2026-11-21T00:00:00.000000");
        let newer = newer.to_string().into_bytes();
        let mut entry = entry(&"0".repeat(64), 1);
        entry.serial = None;
        entry.published_at = Some("2026-11-20T00:00:00Z".parse().unwrap());
        // The installed file held five; the new one two: refused, the file
        // itself gone.
        entry.prefixes = Some(5);
        let got = verify(Provider::Gcp, &newer, Some((&entry, None)), now);
        assert!(
            got.as_ref().is_err_and(|e| e.contains("fewer than half")),
            "{got:?}"
        );
        entry.prefixes = Some(4);
        assert!(verify(Provider::Gcp, &newer, Some((&entry, None)), now).is_ok());
    }

    #[test]
    fn only_the_pinned_urls_are_fetched() {
        let plan = parse_args(&args(&["--fetch-cloud-ip-ranges", "/d"]))
            .unwrap()
            .unwrap();
        assert_eq!(check_pinned(&plan), Ok(()));
        for (provider, origin) in &plan.sources {
            assert_eq!(
                *origin,
                Origin::Url(pinned_url(*provider).unwrap().to_string())
            );
            assert!(pinned_url(*provider).unwrap().starts_with("https://"));
        }
        let mut other = plan.clone();
        other.sources[1].1 = Origin::Url("https://example.com/cloud.json".into());
        assert!(check_pinned(&other).is_err());
        let mut plain = plan;
        plain.sources[0].1 = Origin::Url(
            crate::services::cloud_hosts::AWS_IP_RANGES_URL.replace("https://", "http://"),
        );
        assert!(check_pinned(&plain).is_err());
    }
}
