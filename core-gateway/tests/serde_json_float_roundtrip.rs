// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! serde_json's `float_roundtrip` is on in both gateways (exact float
//! parsing). The evidence canonicaliser's output does not depend on it:
//! the evidence form refuses a non-integral number, integers are written
//! as they were read, and the ECMAScript form writes the shortest text
//! that reads back to the same double, which is the nearest double to the
//! text read with the feature on, and the text itself for every number a
//! writer produces (shortest round-trip forms).

use brutor_evidence::canon::{canonical_bytes, canonical_bytes_ecmascript};
use serde_json::Value;

fn parse(text: &str) -> Value {
    serde_json::from_str(text).expect("JSON")
}

/// The feature is on in this build: a decimal whose nearest double the
/// fast parser would miss by one unit reads exactly.
#[test]
fn floats_are_read_exactly() {
    let v = parse("2.2250738585072011e-308");
    assert_eq!(
        v.as_f64().unwrap().to_bits(),
        // The largest subnormal: the nearest double to the text.
        0x000F_FFFF_FFFF_FFFFu64
    );
    let v = parse("0.30000000000000004");
    assert_eq!(v.as_f64().unwrap(), 0.1 + 0.2);
}

#[test]
fn the_evidence_form_refuses_floats_and_keeps_integers() {
    for text in ["1.5", "0.1", "2.2250738585072011e-308"] {
        assert!(
            canonical_bytes(&parse(&format!("{{\"a\":{text}}}"))).is_err(),
            "{text}"
        );
    }
    let (text, canon) = (
        "{\"b\":1,\"a\":-9007199254740991}",
        "{\"a\":-9007199254740991,\"b\":1}",
    );
    assert_eq!(
        String::from_utf8(canonical_bytes(&parse(text)).unwrap()).unwrap(),
        canon
    );
}

/// The ECMAScript form of every shortest round-trip text is the text
/// itself (as JavaScript writes it), and the form of a longer text is that
/// of its nearest double.
#[test]
fn the_ecmascript_form_is_the_shortest_text_of_the_nearest_double() {
    for (text, canon) in [
        ("0.1", "0.1"),
        ("0.30000000000000004", "0.30000000000000004"),
        ("1.5", "1.5"),
        ("100", "100"),
        ("1e21", "1e+21"),
        ("1e-7", "1e-7"),
        ("123456.789", "123456.789"),
        ("5e-324", "5e-324"),
        ("1.7976931348623157e308", "1.7976931348623157e+308"),
        ("0.1000000000000000055511151231257827", "0.1"),
        ("2.2250738585072011e-308", "2.225073858507201e-308"),
    ] {
        let got = canonical_bytes_ecmascript(&parse(&format!("[{text}]"))).unwrap();
        assert_eq!(
            String::from_utf8(got).unwrap(),
            format!("[{canon}]"),
            "{text}"
        );
    }
}
