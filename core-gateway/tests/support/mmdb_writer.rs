// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A minimal writer of MaxMind DB files, for tests only: no database file
//! is ever committed, so a test builds the one it reads.
//!
//! An IPv6 tree (IPv4 networks under `::/96`, where readers look them up),
//! 32-bit records, data of maps, strings and unsigned integers.

use std::net::IpAddr;

/// A data value.
#[derive(Debug, Clone)]
pub enum Data {
    Str(String),
    U32(u32),
    U64(u64),
    U16(u16),
    Map(Vec<(String, Data)>),
    Array(Vec<Data>),
}

pub fn map(entries: &[(&str, Data)]) -> Data {
    Data::Map(
        entries
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect(),
    )
}

pub fn s(text: &str) -> Data {
    Data::Str(text.to_string())
}

fn control(out: &mut Vec<u8>, kind: u8, size: usize) {
    let (first, extra): (u8, Vec<u8>) = if size < 29 {
        (size as u8, vec![])
    } else if size < 29 + 256 {
        (29, vec![(size - 29) as u8])
    } else if size < 285 + 65_536 {
        let n = size - 285;
        (30, vec![(n >> 8) as u8, n as u8])
    } else {
        let n = size - 65_821;
        (31, vec![(n >> 16) as u8, (n >> 8) as u8, n as u8])
    };
    if kind <= 7 {
        out.push((kind << 5) | first);
    } else {
        out.push(first);
        out.push(kind - 7);
    }
    out.extend(extra);
}

fn uint(out: &mut Vec<u8>, kind: u8, value: u128) {
    let bytes = value.to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count();
    let bytes = &bytes[skip..];
    control(out, kind, bytes.len());
    out.extend_from_slice(bytes);
}

pub fn encode(out: &mut Vec<u8>, data: &Data) {
    match data {
        Data::Str(text) => {
            control(out, 2, text.len());
            out.extend_from_slice(text.as_bytes());
        }
        Data::U16(v) => uint(out, 5, u128::from(*v)),
        Data::U32(v) => uint(out, 6, u128::from(*v)),
        Data::U64(v) => uint(out, 9, u128::from(*v)),
        Data::Array(items) => {
            control(out, 11, items.len());
            for item in items {
                encode(out, item);
            }
        }
        Data::Map(entries) => {
            control(out, 7, entries.len());
            for (k, v) in entries {
                encode(out, &Data::Str(k.clone()));
                encode(out, v);
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Record {
    Empty,
    Node(usize),
    Data(usize),
}

/// Build a database of `records` (network text such as `203.0.113.0/24`
/// or `2001:db8::/32`, and its data), of type `database_type`.
pub fn build(database_type: &str, records: &[(&str, Data)]) -> Vec<u8> {
    let mut nodes: Vec<[Record; 2]> = vec![[Record::Empty, Record::Empty]];
    let mut data = Vec::new();
    for (network, value) in records {
        let (addr, len) = network.split_once('/').expect("a network");
        let len: usize = len.parse().expect("a prefix length");
        let (bits, depth) = match addr.parse::<IpAddr>().expect("an address") {
            IpAddr::V4(v4) => (u128::from(u32::from(v4)), 96 + len),
            IpAddr::V6(v6) => (u128::from(v6), len),
        };
        let offset = data.len();
        encode(&mut data, value);
        let mut node = 0usize;
        for i in 0..depth {
            let bit = ((bits >> (127 - i)) & 1) as usize;
            if i + 1 == depth {
                nodes[node][bit] = Record::Data(offset);
                break;
            }
            node = match nodes[node][bit] {
                Record::Node(n) => n,
                _ => {
                    nodes.push([Record::Empty, Record::Empty]);
                    let n = nodes.len() - 1;
                    nodes[node][bit] = Record::Node(n);
                    n
                }
            };
        }
    }
    let count = nodes.len();
    let mut out = Vec::new();
    for node in &nodes {
        for record in node {
            let value = match *record {
                Record::Empty => count,
                Record::Node(n) => n,
                Record::Data(offset) => count + 16 + offset,
            };
            out.extend_from_slice(&(value as u32).to_be_bytes());
        }
    }
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&data);
    out.extend_from_slice(b"\xAB\xCD\xEFMaxMind.com");
    let metadata = Data::Map(vec![
        ("binary_format_major_version".into(), Data::U16(2)),
        ("binary_format_minor_version".into(), Data::U16(0)),
        ("build_epoch".into(), Data::U64(1_795_132_800)),
        ("database_type".into(), s(database_type)),
        ("description".into(), map(&[("en", s("test database"))])),
        ("ip_version".into(), Data::U16(6)),
        ("languages".into(), Data::Array(vec![s("en")])),
        ("node_count".into(), Data::U32(count as u32)),
        ("record_size".into(), Data::U16(32)),
    ]);
    encode(&mut out, &metadata);
    out
}
