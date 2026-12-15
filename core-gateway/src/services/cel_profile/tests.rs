// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

use super::*;
use serde_json::json;

fn codes(r: Result<Compiled, Vec<ProfileError>>) -> Vec<&'static str> {
    match r {
        Ok(_) => Vec::new(),
        Err(e) => e.iter().map(|e| e.code).collect(),
    }
}

fn rule(src: &str) -> Result<Compiled, Vec<ProfileError>> {
    compile(&RUN_POLICY_RULE, src)
}

fn decision_event(src: &str) -> Result<Compiled, Vec<ProfileError>> {
    compile_with(
        &RUN_POLICY_EVENT,
        src,
        &CompileInput {
            matcher: Some(Matcher {
                role: MatcherRole::Requires,
                timing: Timing::Decision,
            }),
            ..Default::default()
        },
    )
}

fn charge_event(src: &str) -> Result<Compiled, Vec<ProfileError>> {
    compile_with(
        &RUN_POLICY_EVENT,
        src,
        &CompileInput {
            matcher: Some(Matcher {
                role: MatcherRole::AtMost,
                timing: Timing::Charge,
            }),
            ..Default::default()
        },
    )
}

fn step<'a>(args: &'a Value, principal: Option<&'a PrincipalInput>) -> StepInput<'a> {
    StepInput {
        action: "mcp:payments/transfer_funds",
        surface: "mcp",
        args: Some(args),
        principal,
        chain: Some((1, "handle")),
        unix: SAMPLE_UNIX,
    }
}

fn agent() -> PrincipalInput {
    PrincipalInput {
        kind: "agent".into(),
        principal_ref: "agent:ag-1".into(),
        agent_id: Some("ag-1".into()),
        credential_kind: Some("workload_token".into()),
        credential_assurance: Some("workload_pop".into()),
    }
}

/// Evaluate a rule condition against these arguments.
fn eval_rule(src: &str, args: Value) -> Result<bool, EvalError> {
    let c = rule(src).unwrap_or_else(|e| panic!("{src}: {e:?}"));
    let p = agent();
    let scope = StepScope::new(&step(&args, Some(&p)), &c.refs);
    evaluate_bool(&c, scope.context())
}

fn ev<'a>(seq: u64, facts: &'a serde_json::Map<String, Value>) -> EventInput<'a> {
    EventInput {
        seq,
        action: "mcp:risk/credit_limit",
        phase: "response",
        decision: "allowed",
        provenance: "gateway_observed",
        ts: SAMPLE_UNIX - 120,
        facts: Some(facts),
        inputs: None,
    }
}

fn facts(v: Value) -> serde_json::Map<String, Value> {
    v.as_object().unwrap().clone()
}

// --- compile ---------------------------------------------------------------

#[test]
fn the_documented_example_compiles_and_reads_what_it_names() {
    let c = rule("has(action.args.amount) && action.args.amount > 10000").unwrap();
    assert_eq!(c.refs.variables, BTreeSet::from(["action"]));
    assert_eq!(c.refs.arg_paths, BTreeSet::from(["/amount".to_string()]));
    let e = decision_event("event.facts.limit_eur >= action.args.amount").unwrap();
    assert_eq!(e.refs.variables, BTreeSet::from(["action", "event"]));
    assert_eq!(
        e.refs.event_facts,
        BTreeSet::from(["limit_eur".to_string()])
    );
    assert_eq!(e.refs.arg_paths, BTreeSet::from(["/amount".to_string()]));
    assert_eq!(c.source_sha256.len(), 64);
}

#[test]
fn literal_paths_become_json_pointers_and_computed_keys_are_refused() {
    let c = rule(r#"action.args["a-b"] == "x" && action.args.customer.id == "c" && action.args.items[0] == 1"#).unwrap();
    assert_eq!(
        c.refs.arg_paths,
        BTreeSet::from(["/a-b".into(), "/customer/id".into(), "/items/0".into()])
    );
    let c = rule(r#"action.args["a/b~c"] == 1"#).unwrap();
    assert_eq!(c.refs.arg_paths, BTreeSet::from(["/a~1b~0c".to_string()]));
    assert_eq!(
        codes(rule(r#"action.args[action.name] == 1"#)),
        vec!["condition_dynamic_access"]
    );
    assert_eq!(
        codes(rule("action.args.items.exists(k, action.args[k] == 1)")),
        vec!["condition_dynamic_access"]
    );
    assert_eq!(
        codes(rule("size(action.args) > 1")),
        vec!["condition_dynamic_access"]
    );
    assert_eq!(codes(rule("action == 1")), vec!["condition_dynamic_access"]);
    // A comprehension over a literal path's value is allowed.
    let c = rule("action.args.items.all(i, i.qty < 10)").unwrap();
    assert_eq!(c.refs.arg_paths, BTreeSet::from(["/items".to_string()]));
}

#[test]
fn every_compile_code_fires_and_only_where_it_should() {
    assert_eq!(codes(rule("  ")), vec!["condition_empty"]);
    assert_eq!(
        codes(rule("action.args.a >")),
        vec!["condition_parse_error"]
    );
    assert_eq!(
        codes(rule("request.x == 1")),
        vec!["condition_unknown_variable"]
    );
    assert_eq!(
        codes(rule("event.phase == \"response\"")),
        vec!["condition_variable_not_available"]
    );
    assert_eq!(
        codes(charge_event("action.args.amount > 1")),
        vec!["condition_variable_not_available"]
    );
    assert!(codes(charge_event("event.inputs.amount > 100")).is_empty());
    assert_eq!(
        codes(rule("principal.password == \"x\"")),
        vec!["condition_unknown_member"]
    );
    assert_eq!(
        codes(rule("time.unix.x == 1")),
        vec!["condition_unknown_member"]
    );
    assert_eq!(
        codes(rule("uuid() == \"x\"")),
        vec!["condition_function_not_allowed"]
    );
    // No function reads a clock.
    assert_eq!(
        codes(rule("now() > 1")),
        vec!["condition_function_not_allowed"]
    );
    assert_eq!(
        codes(rule(
            "action.args.items.all(i, action.args.items.exists(j, j == i))"
        )),
        vec!["condition_nested_comprehension"]
    );
    assert_eq!(
        codes(rule("action.name.matches(action.surface)")),
        vec!["condition_pattern_not_literal"]
    );
    assert_eq!(
        codes(rule(r#"action.name.matches("(")"#)),
        vec!["condition_pattern_invalid"]
    );
    // Optional chaining is not an operator of the profile.
    assert!(!codes(rule("action.args.?a == 1")).is_empty());
}

#[test]
fn the_limits_are_exact() {
    // Source length.
    let pad = |n: usize| {
        let base = "action.name == \"\"";
        let mut s = String::from("action.name == \"");
        s.push_str(&"a".repeat(n - base.len()));
        s.push('"');
        s
    };
    assert_eq!(pad(4096).len(), 4096);
    assert!(rule(&pad(4096)).is_ok());
    assert_eq!(codes(rule(&pad(4097))), vec!["condition_too_long"]);
    // Depth: `[[…[1]…]] == 1` is the comparison (1), n lists, the literal:
    // n + 2 levels.
    let nested = |n: usize| format!("{}1{} == 1", "[".repeat(n), "]".repeat(n));
    assert!(rule(&nested(MAX_DEPTH - 2)).is_ok());
    assert_eq!(
        codes(rule(&nested(MAX_DEPTH - 1))),
        vec!["condition_too_deep"]
    );
    // Argument paths: 16 and 17.
    let paths = |n: usize| {
        (0..n)
            .map(|i| format!("action.args.a{i} == 1"))
            .collect::<Vec<_>>()
            .join(" || ")
    };
    assert!(rule(&paths(16)).is_ok());
    assert_eq!(
        codes(rule(&paths(17))),
        vec!["condition_too_many_arguments"]
    );
    // Pattern: 256 and 257 bytes.
    let pat = |n: usize| format!(r#"action.name.matches("{}")"#, "a".repeat(n));
    assert!(rule(&pat(256)).is_ok());
    assert_eq!(codes(rule(&pat(257))), vec!["condition_pattern_invalid"]);
}

#[test]
fn facts_and_sensitive_values_are_checked() {
    let declared = vec![
        FactDecl {
            name: "limit_eur".into(),
            kind: Some("number".into()),
            sensitive: false,
        },
        FactDecl {
            name: "iban".into(),
            kind: Some("string".into()),
            sensitive: true,
        },
    ];
    let sensitive = vec!["/customer/iban".to_string()];
    let input = CompileInput {
        matcher: Some(Matcher {
            role: MatcherRole::Requires,
            timing: Timing::Decision,
        }),
        facts: Some(&declared),
        sensitive_args: &sensitive,
    };
    let go = |src: &str| codes(compile_with(&RUN_POLICY_EVENT, src, &input));
    assert!(go("event.facts.limit_eur > 1").is_empty());
    assert_eq!(go("event.facts.score > 1"), vec!["condition_unknown_fact"]);
    assert_eq!(
        go("event.facts.iban == \"x\""),
        vec!["condition_reads_sensitive"]
    );
    assert_eq!(
        go("action.args.customer.iban == \"x\""),
        vec!["condition_reads_sensitive"]
    );
    // Reading the object that holds it is reading it.
    assert_eq!(
        go("has(action.args.customer)"),
        vec!["condition_reads_sensitive"]
    );
    assert_eq!(
        go("event.inputs.customer.iban == \"x\""),
        vec!["condition_reads_sensitive"]
    );
    assert!(go("action.args.customer.name == \"x\"").is_empty());
}

#[test]
fn every_allowed_function_compiles_in_both_run_policy_profiles() {
    for src in [
        "has(action.args.a)",
        "size(action.args.items) > 0",
        "[1, 2].exists(i, i > action.args.n)",
        "[1, 2].exists_one(i, i > action.args.n)",
        "[1, 2].all(i, i > action.args.n)",
        "size([1, 2].filter(i, i > 1)) > 0",
        "size([1, 2].map(i, i + 1)) > 0",
        "action.name.contains(\"pay\")",
        "action.name.matches(\"^mcp:\")",
        "action.name.startsWith(\"mcp:\")",
        "action.name.endsWith(\"funds\")",
        "string(action.args.n) == \"1\"",
        "int(action.args.n) == 1",
        "double(action.args.n) == 1.0",
        "uint(action.args.n) == 1u",
        "action.args.s.lowerAscii() == \"x\"",
        "action.args.s.upperAscii() == \"X\"",
        "action.args.s.split(\",\").size() > 1",
        "time.timestamp > timestamp(\"2026-01-01T00:00:00Z\")",
        "duration(\"1h\") > duration(\"1m\")",
        "time.timestamp.getFullYear() == 2026",
        "time.timestamp.getMonth() == 11",
        "time.timestamp.getDayOfYear() > 0",
        "time.timestamp.getDayOfMonth() >= 0",
        "time.timestamp.getDate() > 0",
        "time.timestamp.getDayOfWeek() >= 0",
        "time.timestamp.getHours() == 12",
        "time.timestamp.getMinutes() == 0",
        "time.timestamp.getSeconds() == 0",
        "time.timestamp.getMilliseconds() == 0",
        "ip(action.args.addr) == \"10.0.0.1\"",
        "isIP(action.args.addr)",
        "cidr(\"10.0.0.0/8\").containsIP(action.args.addr)",
        "isCIDR(action.args.range)",
    ] {
        assert!(rule(src).is_ok(), "{src}: {:?}", rule(src).err());
        assert!(decision_event(src).is_ok(), "{src}");
    }
    // The list the profile publishes is the list it allows.
    assert_eq!(
        schema()["functions"].as_array().unwrap().len(),
        ALLOWED_FUNCTIONS.len()
    );
}

#[test]
fn the_ledger_profile_keeps_its_rules() {
    assert!(compile(&LEDGER, "run.llm_calls > 3").is_ok());
    assert!(compile(&LEDGER, "!run.models.all(m, m.startsWith(\"approved-\"))").is_ok());
    // `action` is not a ledger variable, and a computed key is the ledger's
    // business (its context is the pinned facts object).
    assert_eq!(
        codes(compile(&LEDGER, "action.name == \"x\"")),
        vec!["condition_unknown_variable"]
    );
    assert!(compile(&LEDGER, "run[\"llm_calls\"] > 3").is_ok());
    let e = compile(&LEDGER, "uuid() == \"x\"").unwrap_err();
    assert!(e[0].message.contains("outside the bounded profile"));
}

// --- evaluate --------------------------------------------------------------

#[test]
fn numbers_compare_across_int_and_double() {
    assert_eq!(
        eval_rule("action.args.amount > 10000", json!({"amount": 20000})),
        Ok(true)
    );
    assert_eq!(
        eval_rule("action.args.amount > 10000", json!({"amount": 20000.5})),
        Ok(true)
    );
    assert_eq!(
        eval_rule("action.args.amount > 10000.0", json!({"amount": 20000})),
        Ok(true)
    );
    assert_eq!(
        eval_rule("action.args.amount < 10000.0", json!({"amount": 20000})),
        Ok(false)
    );
    assert_eq!(
        eval_rule("action.args.amount == 1", json!({"amount": 1.0})),
        Ok(true)
    );
}

#[test]
fn an_absent_argument_errors_unless_guarded() {
    assert!(matches!(
        eval_rule("action.args.amount > 10000", json!({})),
        Err(EvalError::Error(_))
    ));
    assert_eq!(
        eval_rule(
            "has(action.args.amount) && action.args.amount > 10000",
            json!({})
        ),
        Ok(false)
    );
    // A value over the size cap is absent.
    let big = "x".repeat(MAX_VALUE_BYTES);
    assert_eq!(
        eval_rule("has(action.args.note)", json!({"note": big})),
        Ok(false)
    );
    assert_eq!(
        eval_rule("has(action.args.note)", json!({"note": "short"})),
        Ok(true)
    );
}

#[test]
fn only_the_paths_a_condition_reads_reach_its_context() {
    let paths = BTreeSet::from(["/a/b".to_string(), "/items".to_string()]);
    let pruned = prune(
        &json!({"a": {"b": 1, "secret": 2}, "items": [1, 2], "other": 3}),
        &paths,
    );
    assert_eq!(pruned, json!({"a": {"b": 1}, "items": [1, 2]}));
}

#[test]
fn strings_time_and_addresses() {
    assert_eq!(
        eval_rule("action.args.s.lowerAscii() == \"abc\"", json!({"s": "AbC"})),
        Ok(true)
    );
    assert_eq!(
        eval_rule(
            "action.args.s.split(\",\") == [\"a\", \"b\"]",
            json!({"s": "a,b"})
        ),
        Ok(true)
    );
    // SAMPLE_UNIX is a Tuesday, noon UTC: time.weekday counts from Monday = 0.
    assert_eq!(
        eval_rule("time.weekday == 1 && time.hour == 12", json!({})),
        Ok(true)
    );
    assert_eq!(
        eval_rule(
            "time.timestamp > timestamp(\"2025-01-01T00:00:00Z\")",
            json!({})
        ),
        Ok(true)
    );
    assert_eq!(
        eval_rule(
            "cidr(\"10.0.0.0/8\").containsIP(action.args.ip)",
            json!({"ip": "10.2.3.4"})
        ),
        Ok(true)
    );
    assert_eq!(
        eval_rule(
            "cidr(\"10.0.0.0/8\").containsIP(action.args.ip)",
            json!({"ip": "11.2.3.4"})
        ),
        Ok(false)
    );
    assert_eq!(
        eval_rule(
            "cidr(\"2001:db8::/32\").containsIP(action.args.ip)",
            json!({"ip": "2001:db8::1"})
        ),
        Ok(true)
    );
    // An IPv4-mapped IPv6 address is the IPv4 address.
    assert_eq!(
        eval_rule(
            "cidr(\"10.0.0.0/8\").containsIP(action.args.ip)",
            json!({"ip": "::ffff:10.0.0.1"})
        ),
        Ok(true)
    );
    assert_eq!(
        eval_rule("isIP(action.args.ip)", json!({"ip": "nope"})),
        Ok(false)
    );
    assert!(matches!(
        eval_rule("ip(action.args.ip) == \"x\"", json!({"ip": "nope"})),
        Err(EvalError::Error(_))
    ));
    assert_eq!(cidr_contains("0.0.0.0/0", "1.2.3.4"), Some(true));
    assert_eq!(cidr_contains("10.0.0.0/33", "10.0.0.1"), None);
    assert_eq!(cidr_contains("10.0.0.0/8", "::1"), Some(false));
}

#[test]
fn a_missing_principal_errors() {
    let c = rule("principal.kind == \"agent\"").unwrap();
    let args = json!({});
    let scope = StepScope::new(&step(&args, None), &c.refs);
    assert!(matches!(
        evaluate_bool(&c, scope.context()),
        Err(EvalError::Error(_))
    ));
    let p = agent();
    let scope = StepScope::new(&step(&args, Some(&p)), &c.refs);
    assert_eq!(evaluate_bool(&c, scope.context()), Ok(true));
}

#[test]
fn a_non_boolean_result_is_not_a_verdict() {
    assert!(matches!(
        eval_rule("action.args.amount + 1", json!({"amount": 1})),
        Err(EvalError::NotBoolean(_))
    ));
}

#[test]
fn an_event_condition_reads_the_event_and_the_step() {
    let c = decision_event("event.facts.limit_eur >= action.args.amount && event.decision == \"allowed\" && event.age_seconds == 120").unwrap();
    let args = json!({"amount": 20000});
    let p = agent();
    let scope = StepScope::new(&step(&args, Some(&p)), &c.refs);
    let enough = facts(json!({"limit_eur": 25000}));
    let short = facts(json!({"limit_eur": 15000}));
    assert_eq!(
        evaluate_bool(&c, &scope.with_event(&ev(1, &enough))),
        Ok(true)
    );
    assert_eq!(
        evaluate_bool(&c, &scope.with_event(&ev(2, &short))),
        Ok(false)
    );
    // An event's value is built once per decision, by its seq.
    assert_eq!(
        evaluate_bool(&c, &scope.with_event(&ev(1, &short))),
        Ok(true)
    );
}

// --- restrictive resolution, budget, index ---------------------------------

#[test]
fn restrictive_resolution_is_the_stricter_value_everywhere() {
    use MatcherRole::*;
    assert_eq!(restrictive(Site::Rule), Resolution::Applies);
    for role in [Requires, OncePerEnabling] {
        assert_eq!(restrictive(Site::Matcher(role)), Resolution::DoesNotMatch);
    }
    for role in [
        InvalidatedBy,
        ForbidsAfter,
        AtMost,
        SumAtMost,
        OncePerCounted,
        Exclusive,
    ] {
        assert_eq!(restrictive(Site::Matcher(role)), Resolution::Matches);
    }
}

#[test]
fn a_rule_condition_that_errors_applies() {
    let c = rule("action.args.amount > 10000").unwrap();
    let args = json!({});
    let scope = StepScope::new(&step(&args, None), &c.refs);
    assert_eq!(
        judge_rule(&c, &scope),
        RuleJudgement {
            applies: true,
            reason: Some(REASON_ERROR)
        }
    );
    let args = json!({"amount": 5000});
    let scope = StepScope::new(&step(&args, None), &c.refs);
    assert_eq!(
        judge_rule(&c, &scope),
        RuleJudgement {
            applies: false,
            reason: None
        }
    );
}

#[test]
fn a_charge_time_condition_charges_on_true_or_error() {
    let c = charge_event("event.inputs.amount > 100").unwrap();
    let f = serde_json::Map::new();
    let big = json!({"amount": 500});
    let small = json!({"amount": 5});
    let mut e = ev(1, &f);
    e.inputs = Some(&big);
    assert!(judge_charge(&c, &e).applies);
    e.inputs = Some(&small);
    assert!(!judge_charge(&c, &e).applies);
    e.inputs = None;
    assert_eq!(
        judge_charge(&c, &e),
        RuleJudgement {
            applies: true,
            reason: Some(REASON_ERROR)
        }
    );
}

fn candidates<'a>(fs: &'a [serde_json::Map<String, Value>]) -> Vec<EventInput<'a>> {
    // Newest first: the highest seq first.
    fs.iter()
        .enumerate()
        .rev()
        .map(|(i, f)| ev(i as u64 + 1, f))
        .collect()
}

#[test]
fn requires_stops_at_the_newest_satisfying_event() {
    let c = decision_event("event.facts.limit_eur >= action.args.amount").unwrap();
    let args = json!({"amount": 20000});
    let scope = StepScope::new(&step(&args, None), &c.refs);
    let fs = vec![
        facts(json!({"limit_eur": 30000})),
        facts(json!({"limit_eur": 10000})),
        facts(json!({"limit_eur": 25000})),
    ];
    let j = judge_matcher(
        &c,
        MatcherRole::Requires,
        &scope,
        candidates(&fs),
        &mut MatcherBudget::default(),
    );
    assert_eq!(
        j,
        MatcherJudgement {
            matched: true,
            relied_on_seq: Some(3),
            reason: None,
            evaluated: 1
        }
    );
    // An event that errors does not satisfy; the next one may.
    let scope = StepScope::new(&step(&args, None), &c.refs);
    let fs = vec![facts(json!({"limit_eur": 30000})), facts(json!({}))];
    let j = judge_matcher(
        &c,
        MatcherRole::Requires,
        &scope,
        candidates(&fs),
        &mut MatcherBudget::default(),
    );
    assert_eq!(
        (j.matched, j.relied_on_seq, j.evaluated),
        (true, Some(1), 2)
    );
    // Only errors: not satisfied, and the refusal says why.
    let scope = StepScope::new(&step(&args, None), &c.refs);
    let fs = vec![facts(json!({}))];
    let j = judge_matcher(
        &c,
        MatcherRole::Requires,
        &scope,
        candidates(&fs),
        &mut MatcherBudget::default(),
    );
    assert_eq!((j.matched, j.reason), (false, Some(REASON_ERROR)));
}

#[test]
fn forbids_after_counts_an_error_as_forbidding() {
    let c = decision_event("event.facts.flag == true").unwrap();
    let scope = StepScope::without_step(
        SAMPLE_UNIX,
        &References {
            event_facts: BTreeSet::from(["flag".to_string(), "limit_eur".to_string()]),
            variables: BTreeSet::from(["event"]),
            ..Default::default()
        },
    );
    let fs = vec![facts(json!({"flag": false})), facts(json!({}))];
    let j = judge_matcher(
        &c,
        MatcherRole::ForbidsAfter,
        &scope,
        candidates(&fs),
        &mut MatcherBudget::default(),
    );
    assert_eq!(
        j,
        MatcherJudgement {
            matched: true,
            relied_on_seq: Some(2),
            reason: Some(REASON_ERROR),
            evaluated: 1
        }
    );
}

#[test]
fn the_budget_is_spent_by_cost_and_its_end_resolves_restrictively() {
    let cheap = decision_event("event.facts.limit_eur >= 25000").unwrap();
    // A cheap condition looks back much further than a count of 32 alone,
    // and over at least 32 with every conditioned rule of a system taking
    // part.
    assert!(cheap.evaluations_per_matcher() > 32 * 3, "{}", cheap.cost);
    assert!(cheap.evaluations_at_the_limits() >= MIN_EVENT_CONDITION_EVALS);
    // An expensive one fewer, and never zero.
    let expensive =
        decision_event("event.facts.limit_eur >= 0 && event.facts.status.matches(\"^ok\")")
            .unwrap();
    assert!(expensive.evaluations_per_matcher() < cheap.evaluations_per_matcher());
    assert!(expensive.evaluations_per_matcher() >= 1);
    // Only the oldest of 40 satisfies; a budget for 32 evaluations ends
    // before it: not satisfied, reason condition_budget.
    let mut fs: Vec<_> = (0..39).map(|_| facts(json!({"limit_eur": 1}))).collect();
    fs.insert(0, facts(json!({"limit_eur": 30000})));
    let scope = StepScope::without_step(
        SAMPLE_UNIX,
        &References {
            event_facts: BTreeSet::from(["flag".to_string(), "limit_eur".to_string()]),
            variables: BTreeSet::from(["event"]),
            ..Default::default()
        },
    );
    let mut budget = MatcherBudget::new(cheap.candidate_cost() * 32);
    let j = judge_matcher(
        &cheap,
        MatcherRole::Requires,
        &scope,
        candidates(&fs),
        &mut budget,
    );
    assert_eq!(
        j,
        MatcherJudgement {
            matched: false,
            relied_on_seq: None,
            reason: Some(REASON_BUDGET),
            evaluated: 32
        }
    );
    // The same budget ending under forbids_after forbids.
    let mut budget = MatcherBudget::new(cheap.candidate_cost() * 32);
    let never = decision_event("event.facts.limit_eur > 1000000").unwrap();
    let j = judge_matcher(
        &never,
        MatcherRole::ForbidsAfter,
        &scope,
        candidates(&fs),
        &mut budget,
    );
    assert_eq!((j.matched, j.reason), (true, Some(REASON_BUDGET)));
    // With the default budget the oldest is reached.
    let j = judge_matcher(
        &cheap,
        MatcherRole::Requires,
        &scope,
        candidates(&fs),
        &mut MatcherBudget::default(),
    );
    assert_eq!((j.matched, j.relied_on_seq), (true, Some(1)));
}

#[test]
fn cost_grows_with_what_an_expression_walks() {
    let c = |s: &str| rule(s).unwrap().cost;
    assert!(c("action.args.a == 1") < c("action.args.s.matches(\"^a\")"));
    assert!(c("action.args.a == 1") * 10 < c("action.args.items.all(i, i > 1)"));
    // A comprehension over a literal list costs its length, not the cap.
    assert!(c("[1, 2, 3].all(i, i > 0)") < c("action.args.items.all(i, i > 0)"));
    // Too costly to save: one evaluation would not fit a matcher's budget.
    let many = (0..8)
        .map(|i| format!("i.matches(\"a{i}\")"))
        .collect::<Vec<_>>()
        .join(" && ");
    assert_eq!(
        codes(rule(&format!("action.args.items.all(i, {many})"))),
        vec!["condition_too_costly"]
    );
}

struct E {
    seq: u64,
    action: &'static str,
    facts: Value,
}

impl IndexedEvent for E {
    fn seq(&self) -> u64 {
        self.seq
    }
    fn action(&self) -> &str {
        self.action
    }
    fn record_value(&self, key: &str) -> Option<&Value> {
        self.facts.get(key)
    }
}

#[test]
fn the_index_narrows_candidates_by_action_and_record_newest_first() {
    let events = vec![
        E {
            seq: 1,
            action: "mcp:risk/credit_limit",
            facts: json!({"customer_id": "a"}),
        },
        E {
            seq: 2,
            action: "mcp:risk/other",
            facts: json!({"customer_id": "a"}),
        },
        E {
            seq: 3,
            action: "mcp:risk/credit_limit",
            facts: json!({"customer_id": "b"}),
        },
        E {
            seq: 4,
            action: "mcp:risk/credit_limit",
            facts: json!({"customer_id": "a"}),
        },
    ];
    let idx = CandidateIndex::new(&events);
    let seqs = |v: Vec<&E>| v.iter().map(|e| e.seq).collect::<Vec<_>>();
    assert_eq!(
        seqs(idx.candidates("mcp:risk/credit_limit", None)),
        vec![4, 3, 1]
    );
    assert_eq!(
        seqs(idx.candidates("mcp:risk/credit_limit", Some(("customer_id", &json!("a"))))),
        vec![4, 1]
    );
    assert_eq!(seqs(idx.candidates("mcp:risk/*", None)), vec![4, 3, 2, 1]);
    assert!(idx.candidates("mcp:none/x", None).is_empty());
}

// --- author time ------------------------------------------------------------

#[test]
fn samples_show_a_missing_guard_and_a_constant() {
    let c = rule("action.args.amount > 10000").unwrap();
    let schema = json!({"type": "object", "properties": {"amount": {"type": "number"}}});
    let s = samples(&c, &[], Some(&schema));
    assert_eq!(s.present, Ok(false));
    assert!(s.absent.is_err());
    let c = rule("has(action.args.amount) && action.args.amount > 0").unwrap();
    let s = samples(&c, &[], Some(&schema));
    assert_eq!((s.present, s.absent), (Ok(true), Ok(false)));
    assert_eq!(constant_value(&rule("1 > 2").unwrap()), Some(false));
    assert_eq!(constant_value(&rule("true").unwrap()), Some(true));
    assert_eq!(constant_value(&c), None);
    assert_eq!(
        schema_type_at(&schema, "/amount"),
        Some(Some("number".into()))
    );
    assert_eq!(schema_type_at(&schema, "/other"), None);
}

#[test]
fn the_schema_publishes_both_profiles_and_the_limits() {
    let s = schema();
    assert_eq!(s["profile_version"], 1);
    let names: Vec<_> = s["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["run_policy_rule", "run_policy_event"]);
    assert_eq!(s["limits"]["max_expression_bytes"], 4096);
    assert_eq!(s["limits"]["min_event_condition_evals"], 32);
}

/// Run `f` on a thread with a worker thread's stack (2 MiB, the async
/// runtime's default).
fn on_worker_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(f)
        .unwrap()
        .join()
        .expect("no stack overflow (an overflow aborts the test process instead)")
}

/// Expressions of `n` nested levels, of each shape the parser and the
/// evaluator recurse on.
fn deep_shapes(n: usize) -> Vec<String> {
    vec![
        format!("{}1{} == 1", "[".repeat(n), "]".repeat(n)),
        format!("{}1{} == 1", "(".repeat(n), ")".repeat(n)),
        format!("{}1{} == 1", "int(".repeat(n), ")".repeat(n)),
        format!("1{} == 1", " + 1".repeat(n)),
        format!("true{}", " && true".repeat(n)),
        format!("{}1 == 1", "true ? 1 : ".repeat(n)),
        format!("{}1 == 1", "-".repeat(n)),
    ]
}

#[test]
fn a_deep_source_is_refused_without_exhausting_the_callers_stack() {
    // Within the length cap, nested as deep as it goes: compiled from a
    // worker's stack, refused, and the process lives.
    for n in [16usize, 64, 400, 1300] {
        for (shape, src) in deep_shapes(n).into_iter().enumerate() {
            if src.len() > MAX_EXPRESSION_BYTES {
                continue;
            }
            for profile in [&LEDGER, &RUN_POLICY_RULE] {
                let src = src.clone();
                let r = on_worker_stack(move || compile(profile, &src).map(|_| ()));
                // Lists and calls nest one AST level each (parentheses add
                // none, and the other shapes are left to the depth check).
                if (shape == 0 || shape == 2) && n > LEDGER_MAX_DEPTH {
                    let codes: Vec<_> = r.unwrap_err().iter().map(|e| e.code).collect();
                    assert!(
                        codes.contains(&"condition_too_deep")
                            || codes.contains(&"expression_too_deep")
                            || codes.contains(&"condition_parse_error"),
                        "{n}: {codes:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn the_deepest_expression_each_profile_accepts_evaluates_on_a_workers_stack() {
    for (profile, limit) in [(&LEDGER, LEDGER_MAX_DEPTH), (&RUN_POLICY_RULE, MAX_DEPTH)] {
        for shape in 0..deep_shapes(1).len() {
            // The deepest of this shape the profile accepts.
            let Some((src, c)) = (1..=limit + 2)
                .rev()
                .map(|n| deep_shapes(n).swap_remove(shape))
                .find_map(|src| compile(profile, &src).ok().map(|c| (src, c)))
            else {
                panic!("{}: shape {shape} never compiles", profile.name);
            };
            let depth = ast_depth(c.program.expression());
            assert!(depth <= limit, "{src}");
            let ok = on_worker_stack(move || {
                let ctx = base_context();
                let _ = c.program.execute(&ctx);
                drop(c);
                true
            });
            assert!(ok, "{}: {src}", profile.name);
        }
    }
}

#[test]
fn a_literal_matches_is_cached_with_the_engines_own_semantics() {
    // Unicode classes, case folding and anchors: the cached engine is the
    // crate's own regex engine, so every pattern means the same.
    let cases = [
        (r#"action.args.s.matches("^\\d+$")"#, "١٢٣", true),
        (r#"action.args.s.matches("(?i)^straße$")"#, "STRASSE", false),
        (r#"action.args.s.matches("(?i)^ÉTÉ$")"#, "été", true),
        (r#"action.args.s.matches("\\bpay\\b")"#, "to pay now", true),
        (r#"matches(action.args.s, "^a")"#, "abc", true),
        (r#"matches(action.args.s, "^a")"#, "cba", false),
    ];
    for (src, value, want) in cases {
        let c = rule(src).unwrap_or_else(|e| panic!("{src}: {e:?}"));
        assert!(
            !format!("{:?}", c.expr).contains("func_name: \"matches\""),
            "{src}: routed to the cache"
        );
        let args = json!({ "s": value });
        let scope = StepScope::new(&step(&args, None), &c.refs);
        assert_eq!(
            evaluate_bool(&c, scope.context()),
            Ok(want),
            "{src} on {value}"
        );
        // The ledger routes its literal patterns to the cache too, and
        // agrees.
        let ledger = compile(&LEDGER, &src.replace("action.args.s", "run.s")).unwrap();
        assert!(
            !format!("{:?}", ledger.expr).contains("func_name: \"matches\""),
            "{src}: the ledger routes to the cache"
        );
        assert_eq!(
            evaluate(&ledger, &json!({ "s": value })).unwrap(),
            json!(want),
            "{src}"
        );
    }
    // Cheap now: a matches costs about a comparison of a long string.
    assert!(rule(r#"action.args.s.matches("^a")"#).unwrap().cost < 32);
}

#[test]
fn llm_actions_read_the_requests_parameters_without_its_messages() {
    let body = json!({
        "model": "gpt-x",
        "max_tokens": 5000,
        "temperature": 0.2,
        "messages": [{"role": "user", "content": "secret"}],
        "system": "be terse",
        "tools": [{"type": "function", "function": {"name": "lookup"}}]
    });
    let args = llm_request_args(&body);
    assert_eq!(args["max_tokens"], 5000);
    assert!(args.get("messages").is_none() && args.get("system").is_none());
    assert!(args.get("tools").is_some());
    assert_eq!(llm_request_args(&json!("not an object")), json!({}));
    let c = rule("has(action.args.max_tokens) && action.args.max_tokens > 4000").unwrap();
    let mut s = step(&args, None);
    s.action = "llm:gpt-x";
    s.surface = "llm";
    let scope = StepScope::new(&s, &c.refs);
    assert_eq!(evaluate_bool(&c, scope.context()), Ok(true));
}

#[test]
fn a_ledger_expression_too_deep_has_its_own_code() {
    let src = format!(
        "{}1{} == 1",
        "[".repeat(LEDGER_MAX_DEPTH),
        "]".repeat(LEDGER_MAX_DEPTH)
    );
    let codes: Vec<_> = compile(&LEDGER, &src)
        .unwrap_err()
        .iter()
        .map(|e| e.code)
        .collect();
    assert_eq!(codes, vec!["expression_too_deep"]);
}

// --- the ledger profile's bounds (R2-rv4-1's CEL sibling) -------------------

/// A list fact of `n` short strings.
fn list_fact(n: usize) -> Value {
    Value::Array((0..n).map(|i| json!(format!("t{i}"))).collect())
}

#[test]
fn a_ledger_expression_may_not_nest_comprehensions() {
    // Nested over list facts: quadratic in the facts, cubic one level down.
    for src in [
        "run.tools.exists(a, run.tools.exists(b, a == b))",
        "run.tools.all(a, run.models.map(b, b + a).size() > 0)",
        "size(run.tools.map(a, run.tools.filter(b, b != a))) > 0",
    ] {
        assert_eq!(
            codes(compile(&LEDGER, src)),
            vec!["condition_nested_comprehension"],
            "{src}"
        );
    }
    // Over literal lists the blow-up needs no fact at all: ten levels of a
    // ten-element list is 10^10 evaluations of the innermost body.
    let ten = "[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]";
    let mut src = "true".to_string();
    for v in 0..10 {
        src = format!("{ten}.all(v{v}, {src})");
    }
    assert!(
        codes(compile(&LEDGER, &src)).contains(&"condition_nested_comprehension"),
        "{src}"
    );
    // One level over a fact, and a sequence of them, still compile.
    assert!(compile(&LEDGER, "run.tools.exists(t, t.startsWith(\"db_\"))").is_ok());
    assert!(
        compile(
            &LEDGER,
            "run.tools.exists(t, t == \"a\") && run.models.all(m, m != \"b\")"
        )
        .is_ok()
    );
}

#[test]
fn a_ledger_expression_past_its_cost_cap_is_refused() {
    let n = LEDGER_MAX_RANGE;
    // `in` walks its list and `+` copies both sides: inside a comprehension
    // over a list fact that is quadratic work, and charged so.
    let walk = compile(&LEDGER, "run.tools.exists(t, t in run.models)").unwrap();
    assert!(walk.cost >= n * n, "{}", walk.cost);
    // Building a list with map or filter copies the accumulator each step.
    let map = compile(&LEDGER, "size(run.tools.map(t, t)) > 0").unwrap();
    assert!(map.cost >= n * n, "{}", map.cost);
    // Past the cap: refused at compile, before any run is evaluated.
    for src in [
        "run.tools.exists(t, size(run.models + run.models + run.tools) == 0)",
        "run.tools.exists(t, t in run.models || t in run.via_system_ids)",
    ] {
        assert_eq!(
            codes(compile(&LEDGER, src)),
            vec!["condition_too_costly"],
            "{src}"
        );
    }
    let many = (0..64)
        .map(|i| format!("t.matches(\"a{i}\")"))
        .collect::<Vec<_>>()
        .join(" || ");
    assert_eq!(
        codes(compile(&LEDGER, &format!("run.tools.exists(t, {many})"))),
        vec!["condition_too_costly"]
    );
    let c = compile(&LEDGER, "run.tools.exists(t, t.matches(\"^admin_\"))").unwrap();
    assert!(c.cost <= LEDGER_MAX_COST, "{}", c.cost);
    assert!(c.cost >= LEDGER_MAX_RANGE, "{}", c.cost);
    // A scalar fact is one element, not a list's worth.
    assert!(
        compile(&LEDGER, "run.prompt_tokens + run.completion_tokens > 9")
            .unwrap()
            .cost
            < 32
    );
}

#[test]
fn a_ledger_pattern_is_a_literal_that_compiles() {
    assert_eq!(
        codes(compile(
            &LEDGER,
            "run.tools.exists(t, t.matches(run.agent_impl_name))"
        )),
        vec!["condition_pattern_not_literal"]
    );
    assert_eq!(
        codes(compile(&LEDGER, r#"run.agent_impl_name.matches("(")"#)),
        vec!["condition_pattern_invalid"]
    );
}

#[test]
fn a_ledger_fact_past_the_value_cap_is_absent_and_the_check_errors() {
    let c = compile(&LEDGER, "size(run.tools) > 0").unwrap();
    let small = json!({"tools": list_fact(8), "llm_call_count": 1});
    assert_eq!(evaluate(&c, &small), Ok(json!(true)));
    let big = json!({"tools": list_fact(LEDGER_MAX_RANGE as usize * 2), "llm_call_count": 1});
    assert!(evaluate(&c, &big).is_err());
    // The other facts of the run still evaluate.
    let other = compile(&LEDGER, "run.llm_call_count > 0").unwrap();
    assert_eq!(evaluate(&other, &big), Ok(json!(true)));
    let huge = json!({"agent_impl_name": "a".repeat(LEDGER_MAX_VALUE_BYTES + 1)});
    let s = compile(&LEDGER, "run.agent_impl_name.startsWith(\"a\")").unwrap();
    assert!(evaluate(&s, &huge).is_err());
}

/// The costliest expressions the ledger profile accepts, over the largest
/// facts it presents (every list at [`LEDGER_MAX_RANGE`], the string at
/// [`LEDGER_MAX_VALUE_BYTES`]), with no element that ends a comprehension
/// early. What one evaluation costs in time is the `cel_profile` bench's
/// `ledger/at_cap/*` (and its ns per unit), not a test's.
const LEDGER_AT_CAP: [&str; 5] = [
    "run.tools.exists(t, t.matches(\"^zz\"))",
    "run.tools.exists(t, run.agent_impl_name.contains(\"b\"))",
    "size(run.tools.map(t, t + t)) == 0",
    "size(run.tools.filter(t, true)) == 0",
    "run.tools.exists(t, t in run.models && false)",
];

fn ledger_facts_at_cap() -> Value {
    let n = LEDGER_MAX_RANGE as usize;
    let long = "a".repeat(LEDGER_MAX_VALUE_BYTES - 2);
    let tools: Vec<Value> = (0..n).map(|i| json!(format!("{i:03}"))).collect();
    json!({"tools": tools, "models": tools, "agent_impl_name": long})
}

/// Counts every read of `run` the evaluator makes: the root context consults
/// it before its variables, and a comprehension's scope holds only its own
/// variables, so each evaluation of `run.<fact>` reaches it once.
struct CountingRun {
    run: CelValue,
    reads: std::sync::atomic::AtomicU64,
}

impl cel::context::VariableResolver for CountingRun {
    fn resolve(&self, variable: &str) -> Option<CelValue> {
        (variable == "run").then(|| {
            self.reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.run.clone()
        })
    }
}

/// The reads of `run` the cost estimate charges for: one per `run` node,
/// a comprehension's loop body once per element of the longest range the
/// estimate assumes ([`size_bound`] under [`LEDGER_COSTS`]).
fn estimated_run_reads(expr: &IdedExpr) -> u64 {
    match &expr.expr {
        Expr::Ident(name) if name == "run" => 1,
        Expr::Comprehension(c) => {
            let range = size_bound(&LEDGER_COSTS, &c.iter_range, &Vec::new());
            estimated_run_reads(&c.iter_range)
                + estimated_run_reads(&c.accu_init)
                + range * (estimated_run_reads(&c.loop_cond) + estimated_run_reads(&c.loop_step))
                + estimated_run_reads(&c.result)
        }
        _ => {
            let mut n = 0;
            for_each_child(expr, &mut |ch| n += estimated_run_reads(ch));
            n
        }
    }
}

#[test]
fn a_ledger_expression_at_its_cost_cap_does_the_work_its_estimate_counts() {
    // The static bound is the run-time bound, counted, not timed: at the
    // published limits every fact is presented (none is absent), each list
    // the evaluator iterates is no longer than the range the estimate
    // multiplies by, and the evaluator reads the facts exactly as often as
    // the estimate charges for (a comprehension's body once per element,
    // never more). The time one cost unit takes is the bench's.
    let facts = ledger_facts(&ledger_facts_at_cap()).unwrap();
    assert!(facts.absent.is_empty(), "absent: {:?}", facts.absent);
    for src in LEDGER_AT_CAP {
        let c = compile(&LEDGER, src).unwrap();
        assert!(c.cost <= LEDGER_MAX_COST, "{src}: {} units", c.cost);
        let counting = CountingRun {
            run: facts.run.clone(),
            reads: Default::default(),
        };
        let mut ctx = base_context();
        ctx.set_variable_resolver(&counting);
        assert!(
            ctx.resolve(&c.expr).is_ok(),
            "{src}: every fact is presented"
        );
        let reads = counting.reads.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(
            reads,
            estimated_run_reads(&c.expr),
            "{src}: the evaluator's reads of the run facts"
        );
        // The same evaluation through the profile's own entry point.
        assert_eq!(
            evaluate_ledger(&c, &facts),
            ctx.resolve(&c.expr)
                .unwrap()
                .json()
                .map_err(|e| e.to_string()),
            "{src}"
        );
    }
}

#[test]
fn the_read_count_sees_an_iteration_the_estimate_does_not_charge_for() {
    // The counter is the evaluator's: a list longer than the range the
    // estimate assumes (here a literal of 300, which the profile would never
    // present as a fact) makes it read more often than the estimate says.
    let c = compile(
        &LEDGER,
        "run.tools.exists(t, run.agent_impl_name.contains(\"b\"))",
    )
    .unwrap();
    let long: Vec<Value> = (0..300).map(|i| json!(i.to_string())).collect();
    let counting = CountingRun {
        run: json_to_cel(&json!({"tools": long, "agent_impl_name": "a"})),
        reads: Default::default(),
    };
    let mut ctx = base_context();
    ctx.set_variable_resolver(&counting);
    assert_eq!(ctx.resolve(&c.expr).unwrap().json().unwrap(), json!(false));
    let reads = counting.reads.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(reads, 301);
    assert!(reads > estimated_run_reads(&c.expr));
}

#[test]
fn the_run_budget_evaluates_checks_while_they_fit() {
    let mut b = LedgerBudget::new();
    assert!(b.try_spend(LEDGER_MAX_COST));
    let fits = (LEDGER_RUN_COST_BUDGET / (LEDGER_MAX_COST + LEDGER_EVAL_OVERHEAD)) as usize;
    let mut spent = 1;
    while b.try_spend(LEDGER_MAX_COST) {
        spent += 1;
    }
    assert_eq!(spent, fits);
    // A cheap check still fits what an expensive one could not.
    assert!(b.try_spend(1) || b.remaining() < 1 + LEDGER_EVAL_OVERHEAD);
}

/// The class, across every profile: no profile evaluates a nested
/// comprehension or an expression past its cost cap.
#[test]
fn every_profile_refuses_nesting_and_a_cost_past_its_cap() {
    let cases: [(&'static Profile, &str, &str); 3] = [
        (&LEDGER, "run.tools", "t"),
        (&RUN_POLICY_RULE, "action.args.items", "t"),
        (&RUN_POLICY_EVENT, "event.inputs.items", "t"),
    ];
    for (profile, list, v) in cases {
        let input = CompileInput {
            matcher: (profile.name == RUN_POLICY_EVENT.name).then_some(Matcher {
                role: MatcherRole::Requires,
                timing: Timing::Decision,
            }),
            ..Default::default()
        };
        let nested = format!("{list}.exists({v}, {list}.exists(u, u == {v}))");
        assert!(
            codes(compile_with(profile, &nested, &input))
                .contains(&"condition_nested_comprehension"),
            "{}: {nested}",
            profile.name
        );
        let costly = format!("{list}.exists({v}, {v} in ({list} + {list} + {list}))");
        assert!(
            codes(compile_with(profile, &costly, &input)).contains(&"condition_too_costly"),
            "{}: {costly}",
            profile.name
        );
    }
}

// ---------------------------------------------------------------------------
// Nesting, counted before the parse
// ---------------------------------------------------------------------------

#[test]
fn the_nesting_of_a_source_is_counted_without_parsing_it() {
    let cases: &[(&str, usize)] = &[
        // Each case's AST depth is the same, except where noted.
        ("1", 1),
        ("a == 1", 2),
        ("a.b.c", 3),
        ("a.b.c == 1", 4),
        ("!a == b", 3),
        ("-1 < 2", 3),
        ("[[1]] == 1", 4),
        ("[1, [2, [3]]]", 4),
        (r#"{"a": [1]}"#, 3),
        ("A{a: 1}", 2),
        ("a[0][1]", 3),
        ("a.?b", 2),
        ("a[?0]", 2),
        ("x in [1, 2]", 3),
        ("f(x)", 2),
        ("x.f(y)", 2),
        ("x.f(y.g(z))", 3),
        ("size(x.y) > 0", 4),
        // The examples of the conditions reference (docs.brutor.ai).
        ("action.args.amount > 10000", 4),
        ("event.facts.limit_eur >= action.args.amount", 6),
        ("a && b && c && d && e && f && g && h", 4),
        // `&&` and `||` build a balanced tree: one level per doubling.
        ("a && b", 2),
        ("a && b && c", 3),
        ("a && b && c && d", 3),
        ("a || b && c", 3),
        ("a ? b : c", 2),
        ("a ? b : c ? d : e", 3),
        // Parentheses add no AST level, but the parser recurses on them.
        ("((1))", 3),
        // `!!` cancels in the AST, but each `!` is a parser level.
        ("!!a", 3),
        // Literals, strings and comments are one token, whatever they hold.
        (r#""((((" == a"#, 2),
        (r#""\")((\"" == a"#, 2),
        ("'''))) [[[ ''' == a", 2),
        (r#"r"\" == a"#, 2),
        (r#"b"((" + rb'[['"#, 2),
        ("a // ((((\n == 1", 2),
        ("1.5e+3 + .5 - 0x1Fu", 3),
        ("1u.size()", 2),
        // Unbalanced sources are counted as if closed at the end (the
        // parser refuses them).
        ("((((", 5),
        (")))", 1),
        ("", 1),
    ];
    for (src, want) in cases {
        assert_eq!(source_nesting(src), *want, "{src:?}");
    }
}

/// The nesting forms: each takes `n` and nests that many levels of one
/// shape around (or after) the leaf `x`.
type Form = (&'static str, fn(usize) -> String);

const FORMS: &[Form] = &[
    ("parentheses", |n| {
        format!("{}x{}", "(".repeat(n), ")".repeat(n))
    }),
    ("lists", |n| format!("{}x{}", "[".repeat(n), "]".repeat(n))),
    ("maps", |n| format!("{}x{}", "{1:".repeat(n), "}".repeat(n))),
    ("messages", |n| {
        format!("{}x{}", "A{a:".repeat(n), "}".repeat(n))
    }),
    ("calls", |n| {
        format!("{}x{}", "int(".repeat(n), ")".repeat(n))
    }),
    ("method arguments", |n| {
        format!("{}x{}", "x.f(".repeat(n), ")".repeat(n))
    }),
    ("index arguments", |n| {
        format!("{}0{}", "x[".repeat(n), "]".repeat(n))
    }),
    ("not", |n| format!("{}x", "!".repeat(n))),
    ("negation", |n| format!("{}x", "-".repeat(n))),
    ("selectors", |n| format!("x{}", ".b".repeat(n))),
    ("indexes", |n| format!("x{}", "[0]".repeat(n))),
    ("method calls", |n| format!("x{}", ".f()".repeat(n))),
    ("additions", |n| format!("x{}", " + x".repeat(n))),
    ("multiplications", |n| format!("x{}", " * x".repeat(n))),
    ("comparisons", |n| format!("x{}", " < x".repeat(n))),
    ("in", |n| format!("x{}", " in x".repeat(n))),
    ("conditionals", |n| format!("{}x", "x ? x : ".repeat(n))),
    ("conditions of conditionals", |n| {
        format!("x{}", " ? x : x".repeat(n))
    }),
    ("mixed", |n| {
        format!("{}x{}", "(![{1:-int(".repeat(n), ")}])".repeat(n))
    }),
];

const PROFILES: [&Profile; 3] = [&LEDGER, &RUN_POLICY_RULE, &RUN_POLICY_EVENT];

/// The largest `n` whose nesting is within `limit`.
fn deepest_within(form: fn(usize) -> String, limit: usize) -> usize {
    let mut n = 0;
    while source_nesting(&form(n + 1)) <= limit {
        n += 1;
        assert!(n < 10_000, "the nesting of the form grows");
    }
    n
}

#[test]
fn each_form_of_nesting_is_refused_just_over_the_limit_and_not_just_under() {
    for profile in PROFILES {
        let limit = depth_limit(profile);
        for (name, form) in FORMS {
            let n = deepest_within(*form, limit);
            assert!(n >= 1, "{name}: one level fits");
            let (under, over) = (form(n), form(n + 1));
            assert!(source_nesting(&over) > limit, "{name}");
            let (u, o) = on_worker_stack(move || {
                (
                    codes(compile(profile, &under)),
                    compile(profile, &over).map(|_| ()).unwrap_err(),
                )
            });
            assert!(
                !u.contains(&depth_code(profile)) && !u.contains(&"condition_parse_error"),
                "{} {name} at {n}: {u:?}",
                profile.name
            );
            let o_codes: Vec<_> = o.iter().map(|e| e.code).collect();
            assert_eq!(
                o_codes,
                vec![depth_code(profile)],
                "{} {name}",
                profile.name
            );
            assert!(
                o[0].message.contains("before it is parsed")
                    && o[0].message.contains(&format!("at most {limit}")),
                "{}",
                o[0].message
            );
        }
    }
}

/// `open` repeated, then `core`, then `close` repeated, as many times as
/// fit in [`MAX_EXPRESSION_BYTES`].
fn at_the_cap(open: &str, core: &str, close: &str) -> String {
    let n = (MAX_EXPRESSION_BYTES - core.len()) / (open.len() + close.len());
    let s = format!("{}{core}{}", open.repeat(n), close.repeat(n));
    assert!(
        s.len() <= MAX_EXPRESSION_BYTES
            && s.len() + open.len() + close.len() > MAX_EXPRESSION_BYTES
    );
    s
}

#[test]
fn every_form_as_long_as_the_cap_allows_is_refused_before_the_parse() {
    // 4,096 bytes of one form: up to 2,047 nested brackets or 4,095 unary
    // operators. The bare parser overflows a worker's stack at about a
    // dozen nested brackets in a debug build.
    let forms = [
        ("(", "x", ")"),
        ("[", "x", "]"),
        ("{1:", "x", "}"),
        ("A{a:", "x", "}"),
        ("int(", "x", ")"),
        ("x[", "0", "]"),
        ("!", "x", ""),
        ("-", "x", ""),
        ("!-", "x", ""),
        ("-!", "x", ""),
        ("", "x", ".b"),
        ("", "x", "[0]"),
        ("", "x", ".f()"),
        ("", "x", ".?b"),
        ("", "x", "+x"),
        ("", "x", "*x"),
        ("", "x", "<x"),
        ("", "x", " in x"),
        ("x?x:", "x", ""),
        ("", "x", "?x:x"),
        ("(![{1:-int(", "x", ")}])"),
        // Never closed.
        ("(", "x", ""),
        ("[", "", ""),
    ];
    for (open, core, close) in forms {
        let src = at_the_cap(open, core, close);
        for profile in PROFILES {
            let src = src.clone();
            let r = on_worker_stack(move || codes(compile(profile, &src)));
            assert_eq!(
                r,
                vec![depth_code(profile)],
                "{} {open}{core}{close}",
                profile.name
            );
        }
    }
}

#[test]
fn a_longer_source_is_refused_by_its_length_before_anything_reads_it() {
    for src in [
        format!("{}1{}", "(".repeat(10_000), ")".repeat(10_000)),
        "!".repeat(100_000) + "x",
        format!("x{}", ".b".repeat(50_000)),
        format!("x{}", " || x".repeat(20_000)),
        format!("\"{}\"", "(".repeat(1 << 20)),
    ] {
        for profile in PROFILES {
            let src = src.clone();
            let r = on_worker_stack(move || codes(compile(profile, &src)));
            assert_eq!(r, vec!["condition_too_long"], "{}", profile.name);
        }
    }
}

#[test]
fn a_long_logical_chain_is_shallow_and_evaluates_on_a_workers_stack() {
    // `&&` and `||` are balanced: 1,000 terms are 11 levels.
    let src = at_the_cap("", "run.a", "||run.a");
    assert!(source_nesting(&src) <= 12, "{}", source_nesting(&src));
    let c = compile(&LEDGER, &src).unwrap_or_else(|e| panic!("{e:?}"));
    let out = on_worker_stack(move || evaluate(&c, &json!({ "a": false })));
    assert_eq!(out.unwrap(), json!(false));
}

#[test]
fn the_parser_has_room_for_the_deepest_source_the_scan_admits() {
    // The compile thread's stack, a quarter of it: the deepest source of
    // each form the scan lets through still parses (a debug build spends
    // about 150 KB of stack per bracket).
    for (name, form) in FORMS {
        let src = form(deepest_within(*form, LEDGER_MAX_DEPTH));
        let done = std::thread::Builder::new()
            .stack_size(COMPILE_STACK_BYTES / 4)
            .spawn(move || {
                let _ = compile_on_this_stack(&LEDGER, &src, &CompileInput::default());
                true
            })
            .unwrap()
            .join()
            .unwrap();
        assert!(done, "{name}");
    }
}

#[test]
fn the_deepest_source_of_each_form_evaluates_on_a_workers_stack() {
    // Parsed whatever the profile says of it, and evaluated with the
    // AST as deep as the profile's limits let it be.
    for (name, form) in FORMS {
        let src = form(deepest_within(*form, LEDGER_MAX_DEPTH)).replace('x', "1");
        let parsed = std::thread::Builder::new()
            .stack_size(COMPILE_STACK_BYTES)
            .spawn(move || cel::Program::compile(&src).ok())
            .unwrap()
            .join()
            .unwrap();
        let Some(program) = parsed else { continue };
        assert!(
            ast_depth(program.expression()) <= LEDGER_MAX_DEPTH,
            "{name}"
        );
        let ok = on_worker_stack(move || {
            let ctx = base_context();
            let _ = program.execute(&ctx);
            drop(program);
            true
        });
        assert!(ok, "{name}");
    }
}

/// Where the profile's source hands a source to the crate's parser, as
/// `fn name` lines.
fn parser_callers(text: &str) -> Vec<String> {
    let mut current = String::new();
    let mut found = Vec::new();
    for line in text.lines() {
        let code = line.split("//").next().unwrap_or("");
        if let Some(rest) = code
            .trim_start()
            .strip_prefix("fn ")
            .or_else(|| code.trim_start().strip_prefix("pub fn "))
        {
            current = rest.split('(').next().unwrap_or("").to_string();
        }
        if code.contains("Program::compile(") || code.contains("Parser::new(") {
            found.push(current.clone());
        }
    }
    found
}

#[test]
fn only_the_scanned_compile_hands_a_source_to_the_parser() {
    // The pattern probe parses a constant; every other source reaches the parser
    // through `compile_on_this_stack`, which only `compile_with` calls,
    // after the scan.
    let src = include_str!("../cel_profile.rs");
    let mut callers = parser_callers(src);
    callers.sort();
    assert_eq!(
        callers,
        vec!["compile_on_this_stack", "regex_check"],
        "{callers:?}"
    );
    let compile_with = src.split("pub fn compile_with(").nth(1).unwrap();
    let body = compile_with.split("\n}\n").next().unwrap();
    let scan = body
        .find("source_nesting(")
        .expect("compile_with scans the source");
    let parse = body
        .find("compile_on_this_stack(")
        .expect("and then compiles it");
    assert!(scan < parse);
    assert_eq!(
        src.matches("compile_on_this_stack(").count(),
        2,
        "defined once, called once"
    );
    // The scan of this test finds what it forbids.
    let planted = "fn sneak(s: &str) {\n    let _ = cel::Program::compile(s);\n}\n";
    assert_eq!(parser_callers(planted), vec!["sneak"]);
}

// ---------------------------------------------------------------------------
// Numbers, sizes and conversions as the CEL specification defines them
// ---------------------------------------------------------------------------

fn eval_rule_value(src: &str, args: Value) -> Result<bool, EvalError> {
    let c = rule(src).unwrap_or_else(|e| panic!("{src}: {e:?}"));
    let scope = StepScope::new(&step(&args, None), &c.refs);
    evaluate_bool(&c, scope.context())
}

fn eval_ledger(src: &str, facts: Value) -> Result<Value, String> {
    let c = compile(&LEDGER, src).unwrap_or_else(|e| panic!("{src}: {e:?}"));
    evaluate(&c, &facts)
}

#[test]
fn a_json_integer_is_an_int_in_both_profiles() {
    // The crate's own JSON conversion makes a non-negative integer a uint,
    // and uint arithmetic with an int literal is an error: a check like
    // these would give no result for any run.
    let cases = [
        (
            "run.tool_call_count * 2 > 5",
            json!({"tool_call_count": 3}),
            json!(true),
        ),
        (
            "run.tool_error_count > run.tool_call_count / 2",
            json!({"tool_error_count": 2, "tool_call_count": 3}),
            json!(true),
        ),
        (
            "run.duration_ms - run.awaiting_human_ms > 1000",
            json!({"duration_ms": 500, "awaiting_human_ms": 1000}),
            json!(false),
        ),
        (
            "run.tool_call_count + 1",
            json!({"tool_call_count": 3}),
            json!(4),
        ),
        (
            "run.tool_call_count - 5",
            json!({"tool_call_count": 3}),
            json!(-2),
        ),
        (
            "run.tool_call_count > -1",
            json!({"tool_call_count": 0}),
            json!(true),
        ),
        (
            "run.tool_call_count == 3",
            json!({"tool_call_count": 3}),
            json!(true),
        ),
        (
            "run.total_cost_usd > 0.5",
            json!({"total_cost_usd": 1}),
            json!(true),
        ),
        (
            "run.total_cost_usd * 2.0 > 1.5",
            json!({"total_cost_usd": 1.0}),
            json!(true),
        ),
        (
            "double(run.tool_call_count) * 1.5",
            json!({"tool_call_count": 3}),
            json!(4.5),
        ),
        (
            "run.tools.all(t, t.n * 2 > 1)",
            json!({"tools": [{"n": 1}, {"n": 2}]}),
            json!(true),
        ),
        // An integer beyond int's range stays a uint, as in a run policy.
        (
            "run.big > 9223372036854775807u",
            json!({"big": 18446744073709551615u64}),
            json!(true),
        ),
    ];
    for (src, facts, want) in cases {
        assert_eq!(
            eval_ledger(src, facts.clone()),
            Ok(want.clone()),
            "{src} on {facts}"
        );
    }
    // As the specification has it, arithmetic takes two numbers of one
    // type (comparison does not): an int times a double is an error.
    assert!(
        eval_ledger(
            "run.total_cost_usd * 2 > 1.5",
            json!({"total_cost_usd": 1.0})
        )
        .is_err()
    );
    assert!(
        eval_ledger(
            "run.tool_call_count * 1.5 > 1.0",
            json!({"tool_call_count": 3})
        )
        .is_err()
    );
    assert!(matches!(
        eval_rule_value("action.args.n * 1.1 > 1000.0", json!({"n": 1000})),
        Err(EvalError::Error(_))
    ));
    // The run-policy profiles, the same.
    for (src, args, want) in [
        ("action.args.n * 3 > 10", json!({"n": 5}), true),
        ("action.args.n - 10 < 0", json!({"n": 5}), true),
        ("action.args.n > -1", json!({"n": 0}), true),
        ("action.args.n > -1", json!({"n": -5}), false),
        ("action.args.n / 2 == 2", json!({"n": 5}), true),
        ("action.args.n == 10", json!({"n": 10.0}), true),
        (
            "action.args.n > 18446744073709551614u",
            json!({"n": 18446744073709551615u64}),
            true,
        ),
    ] {
        assert_eq!(
            eval_rule_value(src, args.clone()),
            Ok(want),
            "{src} on {args}"
        );
    }
}

#[test]
fn the_size_of_a_string_counts_its_code_points() {
    for (src, args, want) in [
        ("size(action.args.s) <= 5", json!({"s": "héllo"}), true),
        ("size(action.args.s) == 5", json!({"s": "héllo"}), true),
        ("action.args.s.size() == 2", json!({"s": "日本"}), true),
        ("size(action.args.s) == 1", json!({"s": "😀"}), true),
        ("size(action.args.s) == 0", json!({"s": ""}), true),
        // Lists and maps count their elements.
        ("size(action.args.l) == 2", json!({"l": ["日本", 1]}), true),
        ("size(action.args.m) == 1", json!({"m": {"k": "v"}}), true),
    ] {
        assert_eq!(
            eval_rule_value(src, args.clone()),
            Ok(want),
            "{src} on {args}"
        );
    }
    assert_eq!(
        eval_ledger("size(run.subject_id)", json!({"subject_id": "日本"})),
        Ok(json!(2))
    );
    assert_eq!(
        eval_ledger("run.subject_id.size() == 2", json!({"subject_id": "日本"})),
        Ok(json!(true))
    );
    // Bytes count bytes.
    assert_eq!(
        eval_ledger("size(b'日本') == 6", json!({})),
        Ok(json!(true))
    );
    // A size of something without one is an error, as before.
    assert!(eval_rule_value("size(action.args.n) > 0", json!({"n": 3})).is_err());
}

#[test]
fn a_conversion_out_of_range_is_an_error_never_a_wrapped_value() {
    let err = |src: &str, args: Value| {
        assert!(
            matches!(eval_rule_value(src, args.clone()), Err(EvalError::Error(_))),
            "{src} on {args}: {:?}",
            eval_rule_value(src, args.clone())
        )
    };
    // uint(-1) was 18446744073709551615.
    err("uint(action.args.n) > 0u", json!({"n": -1}));
    err("uint(action.args.d) == 0u", json!({"d": -0.5}));
    err("uint(action.args.d) == 0u", json!({"d": -1.5}));
    err("uint(action.args.d) > 0u", json!({"d": 1.9e20}));
    err("int(action.args.d) > 0", json!({"d": 9.3e18}));
    err("int(action.args.d) > 0", json!({ "d": TWO_POW_63 }));
    err("int(action.args.d) < 0", json!({"d": -9.3e18}));
    err(
        "int(action.args.u) > 0",
        json!({"u": 18446744073709551615u64}),
    );
    err("int(action.args.s) > 0", json!({"s": "12x"}));
    err("uint(action.args.s) > 0u", json!({"s": "-1"}));
    err("int(action.args.b) > 0", json!({"b": true}));
    // In range: truncated toward zero, as before.
    for (src, args) in [
        ("uint(action.args.n) == 7u", json!({"n": 7})),
        ("uint(action.args.d) == 1u", json!({"d": 1.9})),
        ("uint(action.args.d) == 0u", json!({"d": 0.0})),
        ("int(action.args.d) == -2", json!({"d": -2.7})),
        ("int(action.args.d) == 2", json!({"d": 2.7})),
        (
            "int(action.args.u) == 9223372036854775807",
            json!({"u": 9223372036854775807u64}),
        ),
        (
            "int(action.args.d) == -9223372036854775807 - 1",
            json!({ "d": -TWO_POW_63 }),
        ),
        ("int(action.args.s) == -12", json!({"s": "-12"})),
        ("uint(action.args.s) == 12u", json!({"s": "12"})),
        ("int(uint(action.args.n)) == 3", json!({"n": 3})),
        ("double(action.args.n) / 2.0 == 2.5", json!({"n": 5})),
    ] {
        assert_eq!(
            eval_rule_value(src, args.clone()),
            Ok(true),
            "{src} on {args}"
        );
    }
    // The ledger the same.
    assert!(eval_ledger("uint(run.n - 4)", json!({"n": 3})).is_err());
    assert_eq!(eval_ledger("uint(run.n)", json!({"n": 3})), Ok(json!(3)));
}

#[test]
fn a_routed_function_reads_as_written_in_every_position() {
    // Inside comprehensions, lists, maps and messages, and as a method.
    for (src, args, want) in [
        (
            "action.args.l.all(s, size(s) == 2)",
            json!({"l": ["日本", "ab"]}),
            true,
        ),
        ("[size(action.args.s)] == [2]", json!({"s": "日本"}), true),
        ("{'k': int(action.args.d)}.k == 1", json!({"d": 1.5}), true),
        (
            "action.args.s.size() + size(action.args.s) == 4",
            json!({"s": "日本"}),
            true,
        ),
    ] {
        assert_eq!(
            eval_rule_value(src, args.clone()),
            Ok(want),
            "{src} on {args}"
        );
    }
}
