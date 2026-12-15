// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Conformance: the shared CEL fixture (`cel-conformance.json`, the same
//! file the Brutor Agent Runtime checks its own profile against) through
//! this profile's compile guards and evaluation, and `+` against the CEL
//! specification.

use super::*;
use base64::Engine as _;
use proptest::prelude::*;
use serde_json::json;

const VECTORS: &str = include_str!("cel-conformance.json");

/// The fixture's SHA-256: a change to the shared fixture is a deliberate
/// change of both sides, made here and in the Runtime's copy
/// (`crates/expr/tests/vectors/` in brutor-agent-runtime).
const VECTORS_SHA256: &str = include_str!("cel-conformance.json.sha256");

/// The fixture's variable, as a profile's only free identifier. The ledger
/// rules (free identifiers and the function list) are the rules a `value`
/// vector meets; a `condition` vector's nesting limit is the run-policy one.
const CONFORMANCE: Profile = Profile {
    name: "conformance",
    variables: &["input"],
    version: 1,
    rules: Rules::Ledger,
};

/// Evaluate a compiled expression with `facts` as `input`, as the profile
/// evaluates any expression: the profile's JSON conversion, its context, its
/// error text and the result as JSON.
fn evaluate_input(c: &Compiled, facts: &Value) -> Result<Value, String> {
    let mut ctx = base_context();
    ctx.add_variable_from_value("input", json_to_cel(facts));
    let out = ctx.resolve(&c.expr).map_err(|e| execution_error_text(&e))?;
    out.json()
        .map_err(|e| format!("untranslatable result: {e}"))
}

/// Vectors this profile refuses by a rule of its own, stricter than the
/// fixture (which states what the CEL engine gives), with the code.
const REFUSED_BY_THE_PROFILE: &[(&str, &str)] = &[
    // Comprehensions do not nest in any profile (cost is estimated per
    // level); the Runtime's profile admits it.
    ("macro/nested", "condition_nested_comprehension"),
];

fn compile_and_evaluate(expr: &str, facts: &Value) -> Result<Value, String> {
    let c = compile(&CONFORMANCE, expr).map_err(|e| format!("refused: {e:?}"))?;
    evaluate_input(&c, facts)
}

#[test]
fn the_shared_fixture_is_the_one_both_sides_pin() {
    let digest: String = Sha256::digest(VECTORS.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        digest,
        VECTORS_SHA256.trim(),
        "the shared fixture changed: update its digest here and in the Runtime's copy"
    );
}

#[test]
fn every_vector_of_the_shared_fixture_evaluates_as_it_expects() {
    let doc: Value = serde_json::from_str(VECTORS).expect("the fixture is JSON");
    assert_eq!(doc["schema"], "brutor/cel-conformance/1");
    let variable = doc["variable"].as_str().expect("variable");
    assert_eq!(variable, CONFORMANCE.variables[0]);
    let vectors = doc["vectors"].as_array().expect("vectors");
    let mut names = std::collections::BTreeSet::new();
    let mut failures = Vec::new();
    for vector in vectors {
        let name = vector["name"].as_str().expect("name");
        assert!(names.insert(name), "{name} twice");
        let expr = vector["expr"].as_str().expect("expr");
        let facts = &vector[variable];
        let condition = match vector.get("site").and_then(Value::as_str) {
            None | Some("value") => false,
            Some("condition") => true,
            Some(other) => panic!("{name}: unknown site {other}"),
        };
        let limit = if condition {
            MAX_DEPTH
        } else {
            LEDGER_MAX_DEPTH
        };

        if let Some(code) = vector.get("refused").and_then(Value::as_str) {
            assert_eq!(code, "too_deep", "{name}");
            // Refused by its nesting, counted before the parse: the check
            // `compile_with` makes at the site's limit.
            if source_nesting(expr) <= limit {
                failures.push(format!(
                    "{name}: nests {} levels, within {limit}",
                    source_nesting(expr)
                ));
            }
            if !condition && codes_of(compile(&CONFORMANCE, expr)) != ["expression_too_deep"] {
                failures.push(format!("{name}: the ledger rules did not refuse it"));
            }
            continue;
        }
        if condition && source_nesting(expr) > MAX_DEPTH {
            failures.push(format!(
                "{name}: a condition the run-policy profiles refuse"
            ));
            continue;
        }

        if let Some((_, code)) = REFUSED_BY_THE_PROFILE.iter().find(|(n, _)| *n == name) {
            if codes_of(compile(&CONFORMANCE, expr)) != [*code] {
                failures.push(format!("{name}: not refused with {code}"));
            }
            continue;
        }
        let first = compile_and_evaluate(expr, facts);
        // Every vector replays: a second evaluation gives the same.
        let second = compile_and_evaluate(expr, facts);
        if first != second {
            failures.push(format!("{name}: {first:?}, then {second:?}"));
        }
        let expect_error = vector.get("error").and_then(Value::as_bool) == Some(true);
        match (&first, expect_error) {
            (Err(e), true) => {
                if let Some(code) = vector.get("error_code").and_then(Value::as_str)
                    && !e.starts_with(code)
                {
                    failures.push(format!("{name}: expected {code}, the core gave {e}"));
                }
            }
            (Ok(v), true) => failures.push(format!("{name}: expected an error, got {v}")),
            (Ok(v), false) => {
                if Some(v) != vector.get("result") {
                    failures.push(format!(
                        "{name}: expected {:?}, got {v}",
                        vector.get("result")
                    ));
                } else if condition && !v.is_boolean() {
                    failures.push(format!("{name}: a condition gave {v}"));
                }
            }
            (Err(e), false) => failures.push(format!("{name}: {e}")),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn codes_of(r: Result<Compiled, Vec<ProfileError>>) -> Vec<&'static str> {
    r.err()
        .map(|e| e.iter().map(|e| e.code).collect())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// `+` against the specification
// ---------------------------------------------------------------------------

/// An operand of `+`: what it is, and how the source presents it.
#[derive(Debug, Clone)]
enum Operand {
    List(Vec<i64>),
    Map(Vec<(String, i64)>),
    Str(String),
    Bytes(Vec<u8>),
}

impl Operand {
    /// The operand as a CEL literal.
    fn literal(&self) -> String {
        match self {
            Operand::List(l) => format!(
                "[{}]",
                l.iter().map(i64::to_string).collect::<Vec<_>>().join(", ")
            ),
            Operand::Map(m) => format!(
                "{{{}}}",
                m.iter()
                    .map(|(k, v)| format!("'{k}': {v}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Operand::Str(s) => format!("'{s}'"),
            Operand::Bytes(b) => format!("b'{}'", String::from_utf8_lossy(b)),
        }
    }

    /// The operand as JSON, where JSON has its kind (bytes have none).
    fn json(&self) -> Option<Value> {
        match self {
            Operand::List(l) => Some(json!(l)),
            Operand::Map(m) => Some(Value::Object(
                m.iter().map(|(k, v)| (k.clone(), json!(v))).collect(),
            )),
            Operand::Str(s) => Some(json!(s)),
            Operand::Bytes(_) => None,
        }
    }
}

/// The CEL specification's `+` over these kinds: `list(A) + list(A)`,
/// `string + string` and `bytes + bytes` concatenate; there is no other
/// overload among them, and none that takes a map. `None` is
/// `no_matching_overload`; `Some(true)` a map was involved.
fn spec_add(a: &Operand, b: &Operand) -> Result<Value, bool> {
    match (a, b) {
        (Operand::List(l), Operand::List(r)) => Ok(json!(l.iter().chain(r).collect::<Vec<_>>())),
        (Operand::Str(l), Operand::Str(r)) => Ok(json!(format!("{l}{r}"))),
        (Operand::Bytes(l), Operand::Bytes(r)) => {
            let joined: Vec<u8> = l.iter().chain(r).copied().collect();
            Ok(json!(
                base64::engine::general_purpose::STANDARD.encode(joined)
            ))
        }
        _ => Err(matches!(a, Operand::Map(_)) || matches!(b, Operand::Map(_))),
    }
}

fn operand() -> impl Strategy<Value = Operand> {
    let word = "[a-z0-9]{0,6}";
    prop_oneof![
        prop::collection::vec(-5i64..5, 0..5).prop_map(Operand::List),
        // Distinct keys, so the source's map literal is valid; enough of them
        // that a hash order differs from one map to the next.
        prop::collection::btree_map("[a-z]{1,4}", -5i64..5, 0..8)
            .prop_map(|m| Operand::Map(m.into_iter().collect())),
        word.prop_map(Operand::Str),
        word.prop_map(|s| Operand::Bytes(s.into_bytes())),
    ]
}

/// `a + b` with each operand a literal or read from `input`.
fn source_and_facts(a: &Operand, b: &Operand, a_in: bool, b_in: bool) -> (String, Value) {
    let mut facts = serde_json::Map::new();
    let mut side = |o: &Operand, from_input: bool, name: &str| match o.json() {
        Some(v) if from_input => {
            facts.insert(name.to_string(), v);
            format!("input.{name}")
        }
        _ => o.literal(),
    };
    let left = side(a, a_in, "a");
    let right = side(b, b_in, "b");
    (format!("{left} + {right}"), Value::Object(facts))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// `+` over lists, maps, strings and bytes gives what the specification
    /// gives, in both profiles' evaluation, every time: a concatenation
    /// where an overload exists, and `no_matching_overload` wherever a map
    /// is an operand (the crate's list `+` would append a map's keys in its
    /// hash order).
    #[test]
    fn plus_over_lists_maps_strings_and_bytes_is_the_specifications(
        a in operand(),
        b in operand(),
        a_in in any::<bool>(),
        b_in in any::<bool>(),
    ) {
        let (src, facts) = source_and_facts(&a, &b, a_in, b_in);
        let refused_at_compile = matches!(a, Operand::Map(_)) && !a_in
            || matches!(b, Operand::Map(_)) && !b_in;
        let compiled = compile(&CONFORMANCE, &src);
        if refused_at_compile {
            // A map literal on either side can only fail: refused when saved.
            prop_assert_eq!(codes_of(compiled), vec!["no_matching_overload"], "{}", src);
            return Ok(());
        }
        let compiled = compiled.map_err(|e| TestCaseError::fail(format!("{src}: {e:?}")))?;
        for _ in 0..3 {
            let got = evaluate_input(&compiled, &facts);
            match spec_add(&a, &b) {
                Ok(want) => prop_assert_eq!(got, Ok(want), "{}", src),
                Err(map) => {
                    let e = got.expect_err(&src);
                    if map {
                        prop_assert!(e.starts_with("no_matching_overload"), "{}: {}", src, e);
                    }
                }
            }
        }
    }
}

/// The property's shape, fixed: a list plus a map read from the step is
/// refused, never a list of the map's keys, in a run-policy condition and a
/// ledger expression alike.
#[test]
fn a_list_plus_a_map_is_no_matching_overload_in_every_profile() {
    let args = json!({"l": [1], "m": {"a": 1, "b": 2, "c": 3, "d": 4}});
    for src in [
        "size(action.args.l + action.args.m) > 0",
        "size(action.args.m + action.args.l) > 0",
    ] {
        match eval_rule(src, &args) {
            Err(EvalError::Error(e)) => {
                assert!(e.starts_with("no_matching_overload"), "{src}: {e}")
            }
            other => panic!("{src}: {other:?}"),
        }
    }
    let facts = json!({"tools": ["x"], "unpriced_by_kind": {"a": 1, "b": 2, "c": 3}});
    for src in [
        "run.tools + run.unpriced_by_kind",
        "run.unpriced_by_kind + run.tools",
    ] {
        let c = compile(&LEDGER, src).unwrap_or_else(|e| panic!("{src}: {e:?}"));
        let e = evaluate(&c, &facts).expect_err(src);
        assert!(e.starts_with("no_matching_overload"), "{src}: {e}");
    }
    for src in ["[1] + {'a': 1}", "{'a': 1} + [1]", "run.tools + {}"] {
        assert_eq!(
            codes_of(compile(&LEDGER, src)),
            ["no_matching_overload"],
            "{src}"
        );
    }
    assert_eq!(
        codes_of(compile(&RUN_POLICY_RULE, "size([1] + {'a': 1}) > 0")),
        ["no_matching_overload"]
    );
}

fn eval_rule(src: &str, args: &Value) -> Result<bool, EvalError> {
    let c = compile(&RUN_POLICY_RULE, src).unwrap_or_else(|e| panic!("{src}: {e:?}"));
    let step = StepInput {
        action: "mcp:payments/transfer_funds",
        surface: "mcp",
        args: Some(args),
        principal: None,
        chain: None,
        unix: 0,
    };
    let scope = StepScope::new(&step, &c.refs);
    evaluate_bool(&c, scope.context())
}

/// Every other `+` is the crate's, unchanged: numbers, strings, lists,
/// bytes, and the errors it gives where no overload exists.
#[test]
fn every_other_plus_is_unchanged() {
    let none = json!({});
    for (src, want) in [
        ("1 + 2", json!(3)),
        ("1u + 2u", json!(3)),
        ("1.5 + 2.0", json!(3.5)),
        ("'a' + 'b'", json!("ab")),
        ("[1] + [2, 3]", json!([1, 2, 3])),
        ("b'a' + b'b'", json!("YWI=")),
        ("[1] + [] + [2]", json!([1, 2])),
        (
            "string(timestamp('2026-01-01T00:00:00Z') + duration('1h'))",
            json!("2026-01-01T01:00:00+00:00"),
        ),
    ] {
        assert_eq!(compile_and_evaluate(src, &none), Ok(want), "{src}");
    }
    for src in ["1 + 1.0", "'a' + 1", "[1] + 'a'", "9223372036854775807 + 1"] {
        let e = compile_and_evaluate(src, &none).expect_err(src);
        assert!(!e.starts_with("no_matching_overload"), "{src}: {e}");
    }
}
