// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The operator's IP intelligence databases (`BRUTOR_IP_INTEL_MMDB_PATH`):
//! up to two files in the MaxMind DB format, under the operator's own
//! licence. Brutor ships none.
//!
//! They label an address of class `other` with its autonomous system and
//! country: `as<asn>:<CC>`, `as<asn>` or `<CC>` alone. The AS organisation's
//! name is never read into a label.
//!
//! | Schema | Recognised by `database_type` | Fields read |
//! |---|---|---|
//! | MaxMind (GeoLite2 / GeoIP2, and databases compatible with them) | contains `GeoLite2` or `GeoIP2` | `autonomous_system_number`; `country.iso_code` |
//! | IPinfo | starts with `ipinfo` | `asn` (`"AS123"`); `country_code`, else `country` when it is a two-letter code |
//!
//! A file of any other schema is loaded for its status only, with one
//! warning, and gives no label. MaxMind ships ASN and country as two
//! databases, IPinfo one combined file: the label takes the ASN and the
//! country from whichever file holds them, in the order configured.
//!
//! Files are read whole into memory (no memory map) and checked with the
//! reader's own verification. Lookups go through a cache of 65,536 entries,
//! kept per network (/24 or /48) when every file holds the whole network
//! in one record, per address otherwise; a reload builds a new set with an
//! empty cache.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use maxminddb::Reader;
use moka::sync::Cache;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::services::trusted_proxies::canonical;

/// The most files configured.
pub const MAX_FILES: usize = 2;

/// The largest database read (a full city database is below a quarter of it).
pub const MAX_FILE_BYTES: u64 = 1024 * 1024 * 1024;

/// Entries the lookup cache keeps.
pub const CACHE_ENTRIES: u64 = 65_536;

/// The schema a file's `database_type` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Schema {
    MaxMind,
    IpInfo,
    Unknown,
}

impl Schema {
    pub fn of(database_type: &str) -> Self {
        let lower = database_type.to_ascii_lowercase();
        if lower.contains("geolite2") || lower.contains("geoip2") {
            Schema::MaxMind
        } else if lower.starts_with("ipinfo") {
            Schema::IpInfo
        } else {
            Schema::Unknown
        }
    }
}

/// One configured file's status. The path is never part of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileStatus {
    pub database_type: Option<String>,
    pub build_epoch: Option<u64>,
    pub loaded: bool,
    /// `missing`, `too_large`, `invalid` (not a MaxMind DB file, or it fails
    /// its verification), `schema_unknown`.
    pub error: Option<&'static str>,
}

/// The databases' part of the classification status.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MmdbStatus {
    pub configured: bool,
    pub files: Vec<FileStatus>,
}

impl MmdbStatus {
    pub fn to_json(&self) -> Value {
        json!({
            "configured": self.configured,
            "files": self.files.iter().map(|f| json!({
                "database_type": f.database_type,
                "build_epoch": f.build_epoch,
                "loaded": f.loaded,
                "error": f.error,
            })).collect::<Vec<_>>(),
        })
    }
}

struct Database {
    reader: Reader<Vec<u8>>,
    schema: Schema,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Key {
    /// The /24 or /48 the address is in (masked bits, family).
    Network(u128, bool),
    Address(u128, bool),
}

/// The loaded databases and their cache.
pub struct Databases {
    files: Vec<Database>,
    cache: Cache<Key, Option<Arc<str>>>,
}

impl Default for Databases {
    fn default() -> Self {
        Self::empty()
    }
}

impl std::fmt::Debug for Databases {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Databases")
            .field("files", &self.files.len())
            .finish()
    }
}

#[derive(Deserialize)]
struct MaxMindCountry {
    iso_code: Option<String>,
}

#[derive(Deserialize)]
struct MaxMindRecord {
    autonomous_system_number: Option<u32>,
    country: Option<MaxMindCountry>,
}

#[derive(Deserialize)]
struct IpInfoRecord {
    asn: Option<String>,
    country_code: Option<String>,
    country: Option<String>,
}

/// A two-letter country code, upper-cased; anything else is no code.
fn country_code(code: &str) -> Option<String> {
    (code.len() == 2 && code.bytes().all(|b| b.is_ascii_alphabetic()))
        .then(|| code.to_ascii_uppercase())
}

/// `"AS123"` (any case) → 123.
fn ipinfo_asn(text: &str) -> Option<u32> {
    let digits = text
        .strip_prefix("AS")
        .or_else(|| text.strip_prefix("as"))?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// The label of an ASN and a country.
pub fn label(asn: Option<u32>, country: Option<&str>) -> Option<String> {
    match (asn, country) {
        (Some(asn), Some(cc)) => Some(format!("as{asn}:{cc}")),
        (Some(asn), None) => Some(format!("as{asn}")),
        (None, Some(cc)) => Some(cc.to_string()),
        (None, None) => None,
    }
}

impl Database {
    /// The ASN and country of `ip` in this file, and the prefix length of the
    /// record that holds it (in the address's own family).
    fn lookup(&self, ip: IpAddr) -> (Option<u32>, Option<String>, Option<u8>) {
        let Ok(result) = self.reader.lookup(ip) else {
            return (None, None, None);
        };
        let prefix = result.network().ok().map(|n| n.prefix());
        let (asn, country) = match self.schema {
            Schema::MaxMind => match result.decode::<MaxMindRecord>() {
                Ok(Some(r)) => (
                    r.autonomous_system_number,
                    r.country
                        .and_then(|c| c.iso_code)
                        .as_deref()
                        .and_then(country_code),
                ),
                _ => (None, None),
            },
            Schema::IpInfo => match result.decode::<IpInfoRecord>() {
                Ok(Some(r)) => (
                    r.asn.as_deref().and_then(ipinfo_asn),
                    r.country_code
                        .as_deref()
                        .and_then(country_code)
                        .or_else(|| r.country.as_deref().and_then(country_code)),
                ),
                _ => (None, None),
            },
            Schema::Unknown => (None, None),
        };
        (asn, country, prefix)
    }
}

impl Databases {
    /// No databases: no labels.
    pub fn empty() -> Self {
        Self {
            files: Vec::new(),
            cache: Cache::new(CACHE_ENTRIES),
        }
    }

    /// Whether any file gives labels.
    pub fn is_empty(&self) -> bool {
        self.files.iter().all(|f| f.schema == Schema::Unknown)
    }

    /// Load `paths` (at most [`MAX_FILES`]; the caller refused more). A file
    /// that cannot be read is in the status with its reason; the others
    /// still load.
    pub fn load(paths: &[PathBuf]) -> (Self, MmdbStatus) {
        let mut files = Vec::new();
        let mut status = MmdbStatus {
            configured: !paths.is_empty(),
            files: Vec::new(),
        };
        for path in paths.iter().take(MAX_FILES) {
            match open(path) {
                Ok(database) => {
                    let meta = database.reader.metadata();
                    let unknown = database.schema == Schema::Unknown;
                    if unknown {
                        tracing::warn!(
                            database_type = %meta.database_type,
                            "IP intelligence database of an unknown schema: it gives no labels"
                        );
                    }
                    status.files.push(FileStatus {
                        database_type: Some(meta.database_type.clone()),
                        build_epoch: Some(meta.build_epoch),
                        loaded: !unknown,
                        error: unknown.then_some("schema_unknown"),
                    });
                    files.push(database);
                }
                Err(reason) => {
                    tracing::error!(reason, "IP intelligence database not loaded");
                    status.files.push(FileStatus {
                        database_type: None,
                        build_epoch: None,
                        loaded: false,
                        error: Some(reason),
                    });
                }
            }
        }
        (
            Self {
                files,
                cache: Cache::new(CACHE_ENTRIES),
            },
            status,
        )
    }

    /// The label of `ip` (an address of class `other`).
    pub fn label(&self, ip: IpAddr) -> Option<Arc<str>> {
        if self.is_empty() {
            return None;
        }
        let ip = canonical(ip);
        let (bits, v6) = match ip {
            IpAddr::V4(v4) => (u128::from(u32::from(v4)), false),
            IpAddr::V6(v6) => (u128::from(v6), true),
        };
        let (network_bits, network_mask) = if v6 {
            (48u8, u128::MAX << 80)
        } else {
            (24u8, 0xffff_ff00u128)
        };
        let network = Key::Network(bits & network_mask, v6);
        if let Some(hit) = self.cache.get(&network) {
            return hit;
        }
        let address = Key::Address(bits, v6);
        if let Some(hit) = self.cache.get(&address) {
            return hit;
        }
        let mut asn = None;
        let mut country = None;
        let mut whole_network = true;
        for file in &self.files {
            let (a, c, prefix) = file.lookup(ip);
            asn = asn.or(a);
            country = country.or(c);
            whole_network &= prefix.is_some_and(|p| p <= network_bits);
        }
        let value: Option<Arc<str>> = label(asn, country.as_deref()).map(Arc::from);
        self.cache
            .insert(if whole_network { network } else { address }, value.clone());
        value
    }
}

fn open(path: &Path) -> Result<Database, &'static str> {
    let meta = std::fs::metadata(path).map_err(|_| "missing")?;
    if meta.len() > MAX_FILE_BYTES {
        return Err("too_large");
    }
    let bytes = std::fs::read(path).map_err(|_| "missing")?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err("too_large");
    }
    let reader = Reader::from_source(bytes).map_err(|_| "invalid")?;
    reader.verify().map_err(|_| "invalid")?;
    let schema = Schema::of(&reader.metadata().database_type);
    Ok(Database { reader, schema })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels() {
        assert_eq!(
            label(Some(64500), Some("DE")).as_deref(),
            Some("as64500:DE")
        );
        assert_eq!(label(Some(64500), None).as_deref(), Some("as64500"));
        assert_eq!(label(None, Some("DE")).as_deref(), Some("DE"));
        assert_eq!(label(None, None), None);
    }

    #[test]
    fn schemas() {
        assert_eq!(Schema::of("GeoLite2-ASN"), Schema::MaxMind);
        assert_eq!(Schema::of("GeoIP2-Country"), Schema::MaxMind);
        assert_eq!(
            Schema::of("DBIP-ASN-Lite (compat=GeoLite2-ASN)"),
            Schema::MaxMind
        );
        assert_eq!(Schema::of("ipinfo country_asn.mmdb"), Schema::IpInfo);
        assert_eq!(Schema::of("Something-Else"), Schema::Unknown);
    }

    #[test]
    fn fields_are_tamed() {
        assert_eq!(ipinfo_asn("AS15169"), Some(15169));
        assert_eq!(ipinfo_asn("as7"), Some(7));
        assert_eq!(ipinfo_asn("AS"), None);
        assert_eq!(ipinfo_asn("AS12x"), None);
        assert_eq!(ipinfo_asn("15169"), None);
        assert_eq!(country_code("de").as_deref(), Some("DE"));
        assert_eq!(country_code("Germany"), None);
        assert_eq!(country_code("D1"), None);
    }
}
