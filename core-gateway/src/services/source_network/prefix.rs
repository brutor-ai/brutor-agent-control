// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A client address's network and class.
//!
//! The network is the address's /24 (IPv4, `a.b.c.0/24`) or /48 (IPv6, the
//! first 48 bits zero-filled in RFC 5952 form, `2001:db8:12::/48`). A /48 is
//! one site: the /64s inside it (and the temporary addresses a host rotates
//! through inside its /64) are the same network. An IPv4-mapped IPv6 address
//! is the IPv4 address.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::services::trusted_proxies::canonical;

/// What kind of network an address belongs to. Serialised as the
/// `network_class` column's vocabulary (`link_local`, …).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkClass {
    /// `127.0.0.0/8`, `::1`.
    Loopback,
    /// RFC 1918 and RFC 4193 (`fc00::/7`).
    Private,
    /// RFC 6598 shared address space, `100.64.0.0/10`.
    Cgnat,
    /// `169.254.0.0/16`, `fe80::/10`.
    LinkLocal,
    /// Inside a published cloud provider range (loaded from the operator's
    /// range files). Never produced without them.
    Cloud,
    /// Anything else.
    Other,
}

impl NetworkClass {
    /// Every class, in the vocabulary's order.
    pub const ALL: [NetworkClass; 6] = [
        NetworkClass::Loopback,
        NetworkClass::Private,
        NetworkClass::Cgnat,
        NetworkClass::LinkLocal,
        NetworkClass::Cloud,
        NetworkClass::Other,
    ];

    /// Whether only the cloud range files tell this class apart (`cloud`
    /// from `other`); the special ranges are decided from the address alone.
    pub const fn needs_range_data(self) -> bool {
        matches!(self, NetworkClass::Cloud | NetworkClass::Other)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            NetworkClass::Loopback => "loopback",
            NetworkClass::Private => "private",
            NetworkClass::Cgnat => "cgnat",
            NetworkClass::LinkLocal => "link_local",
            NetworkClass::Cloud => "cloud",
            NetworkClass::Other => "other",
        }
    }
}

/// The network `ip` is recorded in: its /24 (IPv4) or /48 (IPv6).
pub fn prefix(ip: IpAddr) -> String {
    match canonical(ip) {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.0/24")
        }
        IpAddr::V6(v6) => {
            let masked = Ipv6Addr::from(u128::from(v6) & (u128::MAX << 80));
            format!("{masked}/48")
        }
    }
}

/// The class of `ip`'s network without published cloud ranges: a special
/// range's class, or `other`. With ranges loaded, [`super::Classification`]
/// puts an address of no special range inside one in class `cloud`.
pub fn classify(ip: IpAddr) -> NetworkClass {
    special_class(ip).unwrap_or(NetworkClass::Other)
}

/// The class of a special range `ip` is in (loopback, private, shared
/// address space, link-local), or `None`. Special ranges are decided before
/// any cloud range: a provider listing one of them does not make it cloud.
pub fn special_class(ip: IpAddr) -> Option<NetworkClass> {
    match canonical(ip) {
        IpAddr::V4(v4) => special_v4(v4),
        IpAddr::V6(v6) => special_v6(v6),
    }
}

fn special_v4(ip: Ipv4Addr) -> Option<NetworkClass> {
    let [a, b, ..] = ip.octets();
    match (a, b) {
        (127, _) => Some(NetworkClass::Loopback),
        (10, _) | (192, 168) => Some(NetworkClass::Private),
        (172, 16..=31) => Some(NetworkClass::Private),
        (100, 64..=127) => Some(NetworkClass::Cgnat),
        (169, 254) => Some(NetworkClass::LinkLocal),
        _ => None,
    }
}

fn special_v6(ip: Ipv6Addr) -> Option<NetworkClass> {
    let first = ip.segments()[0];
    if ip == Ipv6Addr::LOCALHOST {
        Some(NetworkClass::Loopback)
    } else if first & 0xfe00 == 0xfc00 {
        Some(NetworkClass::Private)
    } else if first & 0xffc0 == 0xfe80 {
        Some(NetworkClass::LinkLocal)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> String {
        prefix(s.parse().unwrap())
    }

    fn class(s: &str) -> &'static str {
        classify(s.parse().unwrap()).as_str()
    }

    #[test]
    fn the_network_is_the_24_or_the_48() {
        assert_eq!(net("203.0.113.77"), "203.0.113.0/24");
        assert_eq!(net("::ffff:203.0.113.77"), "203.0.113.0/24");
        assert_eq!(net("2001:db8:1:2:3::7"), "2001:db8:1::/48");
        assert_eq!(net("2001:db8::7"), "2001:db8::/48");
        assert_eq!(net("2001:0DB8:0012:ffff::1"), "2001:db8:12::/48");
    }

    #[test]
    fn the_addresses_of_one_ipv6_site_are_one_network() {
        // Temporary addresses rotating inside one /64, and two /64s of one /48.
        let site = [
            "2001:db8:aa:1:1111:2222:3333:4444",
            "2001:db8:aa:1:9e3f:12:ab:7",
            "2001:db8:aa:ff:1::1",
        ];
        for ip in site {
            assert_eq!(net(ip), "2001:db8:aa::/48", "{ip}");
        }
        // Another /48 is another network.
        assert_eq!(net("2001:db8:ab:1::1"), "2001:db8:ab::/48");
    }

    #[test]
    fn every_class_at_its_edges() {
        for (ip, want) in [
            ("127.0.0.1", "loopback"),
            ("127.255.255.255", "loopback"),
            ("::1", "loopback"),
            ("::ffff:127.0.0.1", "loopback"),
            ("10.0.0.0", "private"),
            ("10.255.255.255", "private"),
            ("172.16.0.0", "private"),
            ("172.31.255.255", "private"),
            ("172.15.255.255", "other"),
            ("172.32.0.0", "other"),
            ("192.168.0.1", "private"),
            ("192.169.0.1", "other"),
            ("fc00::1", "private"),
            ("fdff:ffff::1", "private"),
            ("fe00::1", "other"),
            ("100.64.0.0", "cgnat"),
            ("100.127.255.255", "cgnat"),
            ("100.63.255.255", "other"),
            ("100.128.0.0", "other"),
            ("169.254.1.1", "link_local"),
            ("fe80::1", "link_local"),
            ("febf::1", "link_local"),
            ("fec0::1", "other"),
            ("203.0.113.9", "other"),
            ("2001:db8::1", "other"),
        ] {
            assert_eq!(class(ip), want, "{ip}");
        }
    }
}
