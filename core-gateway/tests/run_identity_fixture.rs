// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Run identity held to the shared cases in
//! `tests/fixtures/run_identity_cases.json`: the principal, the asserted
//! runs and sessions, the encrypted run handle (issue, verify, inspect),
//! resolution, stamping, the run path, the opening of a run, the vocabulary
//! and the refusals. The control plane reads the same file from this
//! repository, so both planes agree on every case.
//!
//! Every section is accounted for: run here, run by the crate's own unit
//! tests (what needs the nonce injected or the crate's private access), or
//! listed in [`PENDING`] until the code it pins lands. The list only
//! shrinks: a listed case that passes fails this test, and so does an
//! unlisted case that fails.

use std::collections::{BTreeMap, BTreeSet};

use axum::http::{HeaderMap, HeaderName, HeaderValue};
use base64::Engine as _;
use brutor_gateway_core::services::a2a_delegation::{
    DelegationChain, HEADER_RUN_ID, HEADER_SESSION_ID, TraceContinuity,
};
use brutor_gateway_core::services::cache::usage_state::DimKind;
use brutor_gateway_core::services::data_scope;
use brutor_gateway_core::services::refusal_envelope;
use brutor_gateway_core::services::run_admission::AdmissionRefusal;
use brutor_gateway_core::services::run_budget::{self, BookingSurface};
use brutor_gateway_core::services::run_continuity::{
    self, CallerClass, ContinuityNode, ContinuitySource, RunContinuity,
};
use brutor_gateway_core::services::run_controls::StepKind;
use brutor_gateway_core::services::run_identity::{
    self, Continuity, HandleCheck, HandleKey, HandleKeyError, HandleKeyState, HandleKeys,
    RunContext, RunContextReason, RunContextRefusal, RunIdentityRefusal, RunPath, Stamp,
    handle_key_context,
};
use brutor_gateway_core::services::run_ledger;
use serde_json::Value;
use sha2::Digest as _;
use ulid::Ulid;

const FIXTURE: &str = include_str!("fixtures/run_identity_cases.json");

/// The recorded hash of the shared file: a copy that drifted from the
/// normative one fails here.
const FIXTURE_SHA256: &str = "f0d5f3ba7cb993e2fae13e199f537af8d3e7dc5139480b8ecba5b78dc25a1dea";

/// Every section, with its number of cases.
const SECTIONS: &[(&str, usize)] = &[
    ("principal_cases", 12),
    ("row_principal_cases", 14),
    ("asserted_root_cases", 8),
    ("asserted_session_cases", 9),
    ("handle_issue_cases", 12),
    ("handle_verify_cases", 62),
    ("handle_inspect_cases", 10),
    ("resolution_cases", 43),
    ("stamp_cases", 6),
    ("run_path_cases", 8),
    ("open_run_cases", 16),
    ("depth_cases", 37),
    ("continuity_cases", 18),
    ("ceiling_cases", 12),
    ("protected_cases", 44),
    ("step_cases", 28),
    ("open_set_cases", 9),
    ("booking_cases", 9),
    ("vocabulary_cases", 20),
    ("refusal_cases", 10),
    ("run_facts_cases", 10),
];

/// Sections the integration suite runs against a real database and Redis:
/// the run step (`tests/integration/run_step_cases.rs`).
const IN_INTEGRATION: &[&str] = &["step_cases"];

/// Sections the crate's unit tests run in full (`run_identity` tests
/// `fixture_vectors`): the exact issued bytes need the nonce injected, the
/// principal needs a full credential context. This file runs what of them
/// the public interface shows.
const IN_CRATE: &[&str] = &[
    "principal_cases",
    "handle_issue_cases",
    "handle_inspect_cases",
    "stamp_cases",
];

/// What does not pass yet, by section (`section`) or case
/// (`section/case`). Only ever shrinks.
const PENDING: &[&str] = &[];

fn fixture() -> Value {
    let fixture: Value = serde_json::from_str(FIXTURE).expect("the fixture is JSON");
    assert_eq!(fixture["schema"], "brutor/run-identity-cases/1");
    fixture
}

fn constants() -> Value {
    fixture()["constants"].clone()
}

fn text(v: &Value) -> Option<&str> {
    v.as_str()
}

fn int(v: &Value) -> i64 {
    v.as_i64().unwrap_or_else(|| panic!("an integer: {v}"))
}

// ---------------------------------------------------------------------------
// The fixture's keys: raw HKDF over its test material
// ---------------------------------------------------------------------------

#[path = "support/run_identity_fixture_keys.rs"]
mod fixture_keys;

/// The fixture's run-handle keys.
fn fixture_keys_of() -> fixture_keys::FixtureKeys {
    fixture_keys::FixtureKeys::new(&constants())
}

/// The tenant's key of the asserted runs and sessions: the fixture's fixed
/// test key (the gateway's is the keyring's `asserted-id` purpose, pinned
/// by the keyring vectors).
fn asserted_key(tenant: &str) -> Vec<u8> {
    let hex = constants()["asserted_id_keys"][tenant]
        .as_str()
        .unwrap_or_else(|| panic!("no asserted-id key for {tenant}"))
        .to_owned();
    let key: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect();
    assert_eq!(key.len(), 32, "{tenant}");
    key
}

/// The call-chain key the fixture's chains are signed with: a keyring
/// version's key (the fixture's chains are labels, not bytes, so any one
/// key of a version serves).
fn chain_key() -> brutor_gateway_core::services::encryption::keyring::DerivedKey {
    brutor_gateway_core::services::encryption::keyring::DerivedKey {
        kid: "kr-fixture".into(),
        key: brutor_gateway_core::services::encryption::keyring::SecretKey::from_bytes([0x5c; 32]),
    }
}

fn tenant() -> String {
    constants()["tenant"].as_str().expect("tenant").to_owned()
}

fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in pairs {
        map.insert(
            HeaderName::from_bytes(name.as_bytes()).expect("a header name"),
            HeaderValue::from_bytes(value.as_bytes()).expect("a header value"),
        );
    }
    map
}

// ---------------------------------------------------------------------------
// Runners: one result per case
// ---------------------------------------------------------------------------

type Outcome = Result<(), String>;

/// A section's runner: one case, and the roots earlier cases resolved to.
type Runner<'a> = Box<dyn Fn(&Value, &mut BTreeMap<String, String>) -> Outcome + 'a>;

fn check(ok: bool, what: impl FnOnce() -> String) -> Outcome {
    if ok { Ok(()) } else { Err(what()) }
}

fn eq<T: PartialEq + std::fmt::Debug>(what: &str, got: T, want: T) -> Outcome {
    check(got == want, || {
        format!("{what}: got {got:?}, want {want:?}")
    })
}

fn row_principal(case: &Value) -> Outcome {
    let got = run_identity::principal_of_row(
        text(&case["actor_agent_id"]),
        text(&case["credential_kind"]),
        text(&case["credential_ref"]),
    );
    eq("principal", got.as_deref(), text(&case["expect"]))
}

fn asserted_root(case: &Value) -> Outcome {
    let tenant = case["tenant"].as_str().expect("tenant");
    let r = run_identity::resolve_with(
        &fixture_keys_of(),
        &run_identity::TenantKeys {
            chain: &chain_key(),
            asserted: Some(&asserted_key(tenant)),
            carried: &[],
        },
        tenant,
        text(&case["principal_ref"]),
        &headers(&[(HEADER_RUN_ID, case["run_id"].as_str().expect("run_id"))]),
        int(&constants()["clock_unix"]),
    )
    .map_err(|e| format!("{e:?}"))?;
    eq(
        "continuity",
        r.trace_continuity,
        TraceContinuity::ClientAsserted,
    )?;
    eq(
        "root",
        r.root_task_id().as_str(),
        case["root"].as_str().expect("root"),
    )
}

fn asserted_session(case: &Value) -> Outcome {
    let mut pairs = Vec::new();
    if let Some(id) = text(&case["session_id"]) {
        pairs.push((HEADER_SESSION_ID, id));
    }
    let got = run_identity::resolve_session_with(
        Some(&asserted_key(&tenant())),
        text(&case["principal_ref"]),
        &headers(&pairs),
    )
    .expect("the key is given");
    eq(
        "session",
        got.map(|s| s.to_string()).as_deref(),
        text(&case["session"]),
    )
}

/// The public face of an issue vector: its handle verifies to what was
/// issued, and its sizes are the recorded ones. The exact bytes are pinned
/// by the crate's unit tests.
fn handle_issue(case: &Value) -> Outcome {
    let handle = case["handle"].as_str().expect("handle");
    eq(
        "handle bytes",
        handle.len() as i64,
        int(&case["handle_bytes"]),
    )?;
    let sealed = handle.rsplit('.').next().expect("sealed");
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(sealed)
        .map_err(|e| e.to_string())?;
    eq(
        "plaintext length",
        raw.len() as i64 - 40,
        int(&case["plaintext_len"]),
    )?;
    let keys = fixture_keys_of();
    let kid = case["kid"].as_str().expect("kid");
    let tenant = case["tenant"].as_str().expect("tenant");
    let iat = int(&case["iat"]);
    let check = run_identity::verify_with(&keys, tenant, handle, text(&case["principal_ref"]), iat);
    if keys.state(kid, iat) == HandleKeyState::Unusable {
        return eq("retired key", check, HandleCheck::SigFailed { step: 2 });
    }
    match check {
        HandleCheck::Valid(v) => {
            eq(
                "root",
                v.root.to_string().as_str(),
                case["root"].as_str().expect("root"),
            )?;
            eq("dep", i64::from(v.dep), int(&case["dep"]))?;
            eq("sys", v.sys.as_deref(), text(&case["ai_system_id"]))?;
            eq("by", v.by.as_str(), case["opened_by"].as_str().expect("by"))?;
            eq("iat", v.iat, iat)?;
            eq("exp", v.exp, int(&case["exp"]))?;
            eq("kid", v.kid.as_str(), kid)
        }
        HandleCheck::Expired { .. } if int(&case["exp"]) == iat => Ok(()),
        other => Err(format!("{other:?}")),
    }
}

fn expected_check(expect: &Value) -> HandleCheck {
    let kid = || expect["kid"].as_str().expect("kid").to_owned();
    match expect["result"].as_str() {
        Some("valid") => HandleCheck::Valid(run_identity::ValidHandle {
            root: expect["root"]
                .as_str()
                .expect("root")
                .parse()
                .expect("ulid"),
            dep: int(&expect["dep"]) as u32,
            sys: text(&expect["sys"]).map(str::to_owned),
            by: expect["by"].as_str().expect("by").to_owned(),
            iat: int(&expect["iat"]),
            exp: 0,
            kid: kid(),
        }),
        Some("expired") => HandleCheck::Expired { kid: kid() },
        Some("principal_mismatch") => HandleCheck::PrincipalMismatch { kid: kid() },
        Some("sig_failed") => HandleCheck::SigFailed {
            step: int(&expect["failed_step"]) as u8,
        },
        other => panic!("result {other:?}"),
    }
}

/// A valid result compared without its expiry (no vector records it).
fn without_exp(check: HandleCheck) -> HandleCheck {
    match check {
        HandleCheck::Valid(mut v) => {
            v.exp = 0;
            HandleCheck::Valid(v)
        }
        other => other,
    }
}

fn handle_verify(case: &Value) -> Outcome {
    let handle = case["handle"].as_str().expect("handle");
    eq(
        "handle bytes",
        handle.len() as i64,
        int(&case["handle_bytes"]),
    )?;
    let got = run_identity::verify_with(
        &fixture_keys_of(),
        case["request_tenant"].as_str().expect("tenant"),
        handle,
        text(&case["request_principal"]),
        int(&case["now"]),
    );
    eq("result", without_exp(got), expected_check(&case["expect"]))
}

/// The public face of an inspection: what verification of the same handle
/// by its own principal says.
fn handle_inspect(case: &Value) -> Outcome {
    let e = &case["expect"];
    let got = without_exp(run_identity::verify_with(
        &fixture_keys_of(),
        case["request_tenant"].as_str().expect("tenant"),
        case["handle"].as_str().expect("handle"),
        text(&e["principal_ref"]),
        int(&case["now"]),
    ));
    let want = match e["result"].as_str() {
        Some("valid") => HandleCheck::Valid(run_identity::ValidHandle {
            root: e["root_task_id"]
                .as_str()
                .expect("root")
                .parse()
                .expect("ulid"),
            dep: int(&e["delegation_depth"]) as u32,
            sys: text(&e["ai_system_id"]).map(str::to_owned),
            by: e["opened_by"].as_str().expect("by").to_owned(),
            iat: brutor_time::UtcDateTime::parse_rfc3339(e["issued_at"].as_str().expect("at"))
                .expect("a time")
                .unix_seconds(),
            exp: 0,
            kid: e["kid"].as_str().expect("kid").to_owned(),
        }),
        Some("expired") => HandleCheck::Expired {
            kid: e["kid"].as_str().expect("kid").to_owned(),
        },
        _ => HandleCheck::SigFailed {
            step: int(&e["failed_step"]) as u8,
        },
    };
    eq("result", got, want)
}

/// The chain headers of a resolution case, under the fixture's delegation
/// key, and the root of the chain they carry. The chain is issued as the
/// case says: `valid` for the case's principal and live at its `now` (a
/// case with no principal gets the chain issued for nobody, all such a
/// caller could hold), `other_principal` for another principal, `unbound`
/// for nobody (an upstream's copy), `expired` for the case's principal but
/// past its expiry and the skew, `earlier_format` signed as the previous
/// format (v2) did.
fn chain_headers(
    case: &Value,
    key: &brutor_gateway_core::services::encryption::keyring::DerivedKey,
) -> (Vec<(String, String)>, Option<Ulid>) {
    use brutor_gateway_core::services::a2a_delegation::{
        DELEGATION_FRESHNESS_LEEWAY_SECS, HEADER_SIG, Issue,
    };
    let kind = case["headers"]["chain"].as_str().expect("chain");
    if kind == "none" {
        return (Vec::new(), None);
    }
    let depth = case["headers"]["chain_depth"].as_u64().unwrap_or(1) as u32;
    let root = Ulid::new();
    let chain = DelegationChain {
        root_task_id: root,
        parent_task_id: Ulid::new(),
        depth,
        actor_agent_id: None,
        subject: None,
    };
    let principal = text(&case["principal_ref"]);
    let now = int(&case["now"]);
    let issue = match kind {
        "other_principal" => Issue::at(Some("agent:someone-else"), now),
        "unbound" => Issue::at(None, now),
        "expired" => Issue {
            presenter: principal,
            expires_at: now - DELEGATION_FRESHNESS_LEEWAY_SECS as i64 - 1,
        },
        _ => Issue::at(principal, now),
    };
    let mut pairs: Vec<(String, String)> = chain
        .to_header_pairs(key, &issue)
        .into_iter()
        .map(|(n, v)| (n.to_owned(), v))
        .collect();
    match kind {
        "valid" | "other_principal" | "unbound" | "expired" => {}
        "unsigned" => pairs.retain(|(n, _)| !n.ends_with("-sig")),
        "tampered" => {
            for (n, v) in &mut pairs {
                if n.ends_with("-depth") {
                    *v = (depth + 1).to_string();
                }
            }
        }
        "earlier_format" => {
            use hmac::Mac as _;
            let mut mac =
                hmac::Hmac::<sha2::Sha256>::new_from_slice(key.key.expose()).expect("any key");
            mac.update(format!("{root}\0{}\0{depth}", chain.parent_task_id).as_bytes());
            let v2 = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(mac.finalize().into_bytes());
            for (n, v) in &mut pairs {
                if n == HEADER_SIG {
                    *v = v2.clone();
                }
            }
        }
        other => panic!("chain {other}"),
    }
    (pairs, Some(root))
}

fn resolution(
    case: &Value,
    all: &BTreeMap<String, Value>,
    roots: &mut BTreeMap<String, String>,
) -> Outcome {
    let tenant = tenant();
    let key = chain_key();
    let asserted = asserted_key(&tenant);
    let (mut pairs, chain_root) = chain_headers(case, &key);
    if let Some(run_id) = text(&case["headers"]["run_id"]) {
        pairs.push((HEADER_RUN_ID.to_owned(), run_id.to_owned()));
    }
    let borrowed: Vec<(&str, &str)> = pairs
        .iter()
        .map(|(n, v)| (n.as_str(), v.as_str()))
        .collect();
    let got = run_identity::resolve_with(
        &fixture_keys_of(),
        &run_identity::TenantKeys {
            chain: &key,
            asserted: Some(&asserted),
            carried: &[],
        },
        &tenant,
        text(&case["principal_ref"]),
        &headers(&borrowed),
        int(&case["now"]),
    );
    let e = &case["expect"];
    if !e["refusal"].is_null() {
        eq(
            "refusal",
            got.err(),
            Some(RunContextRefusal::PrincipalMismatch),
        )?;
        return eq(
            "code",
            RunIdentityRefusal::Context(Box::new(context_of(RunContextReason::PrincipalMismatch)))
                .code(),
            e["refusal"]["code"].as_str().expect("code"),
        );
    }
    let r = got.map_err(|e| format!("refused: {e:?}"))?;
    eq(
        "trace_continuity",
        r.trace_continuity.as_str(),
        e["trace_continuity"].as_str().expect("trace"),
    )?;
    eq(
        "continuity",
        r.continuity().as_str(),
        e["continuity"].as_str().expect("c"),
    )?;
    eq(
        "starts_run",
        r.starts_run,
        e["starts_run"].as_bool().expect("starts_run"),
    )?;
    eq(
        "opened_by",
        r.opened_by.as_str(),
        e["opened_by"].as_str().expect("by"),
    )?;
    eq(
        "handle_ai_system_id",
        r.handle_ai_system_id.as_deref(),
        text(&e["handle_ai_system_id"]),
    )?;
    eq(
        "presented_depth",
        i64::from(r.presented_depth),
        int(&e["presented_depth"]),
    )?;
    eq(
        "depth_source",
        r.depth_source.as_str(),
        e["depth_source"].as_str().expect("src"),
    )?;
    let root = r.root_task_id();
    match e["root"].as_str().expect("root") {
        "new" => eq("a new root", root.clone(), r.current_task_id.to_string())?,
        "chain" => eq(
            "the chain's root",
            Some(root.clone()),
            chain_root.map(|r| r.to_string()),
        )?,
        "asserted" | "handle" => eq("root", Some(root.as_str()), text(&e["root_task_id"]))?,
        same if same.starts_with("same_as:") => {
            let other = &same["same_as:".len()..];
            let want = roots.get(other).cloned().or_else(|| {
                all[other]["expect"]["root_task_id"]
                    .as_str()
                    .map(str::to_owned)
            });
            eq("the same root as another case", Some(root.clone()), want)?;
        }
        other => return Err(format!("root {other}")),
    }
    roots.insert(case["name"].as_str().expect("name").to_owned(), root);
    Ok(())
}

/// The public face of a stamp: what the stamp says, compared with what the
/// recorded handle opens to (its exact bytes are pinned in the crate).
fn stamp(case: &Value) -> Outcome {
    let principal = text(&case["principal_ref"]);
    let continuity = match case["continuity"].as_str() {
        Some("handle") => TraceContinuity::Handle,
        Some("chain") => TraceContinuity::Verified,
        Some("asserted") => TraceContinuity::ClientAsserted,
        _ => TraceContinuity::Minted,
    };
    let root: Ulid = case["root"].as_str().expect("root").parse().expect("ulid");
    let depth = int(&case["effective_depth"]) as u32;
    // The resolution's chain carries the step's effective depth.
    let resolution = run_identity::RunResolution {
        chain: DelegationChain {
            depth,
            ..DelegationChain::root(root)
        },
        current_task_id: Ulid::new(),
        trace_continuity: continuity,
        principal_ref: principal.map(str::to_owned),
        opened_by: case["opened_by"].as_str().expect("by").to_owned(),
        handle_ai_system_id: text(&case["presented_sys"]).map(str::to_owned),
        starts_run: continuity != TraceContinuity::Handle
            && continuity != TraceContinuity::Verified,
        presented_depth: depth,
        depth_source: run_identity::DepthSource::Root,
        tenant_id: tenant(),
        caller: brutor_gateway_core::services::run_continuity::CallerClass::Principal,
    };
    let now = int(&case["now"]);
    let expect = case["expect"].as_str().expect("expect");
    match run_identity::stamp_of(&resolution, text(&case["acting_ai_system_id"]), now) {
        Stamp::RawRoot(raw) => eq("raw root", raw.as_str(), expect),
        Stamp::Handle(claims) => {
            let check =
                run_identity::verify_with(&fixture_keys_of(), &tenant(), expect, principal, now);
            let HandleCheck::Valid(v) = check else {
                return Err(format!("the recorded handle: {check:?}"));
            };
            eq("root", claims.root, v.root)?;
            eq("dep", claims.dep, v.dep)?;
            eq("sys", claims.sys, v.sys)?;
            eq("by", claims.by, v.by)?;
            eq("iat", claims.iat, v.iat)?;
            eq("exp", claims.exp, v.exp)
        }
    }
}

fn run_path(case: &Value) -> Outcome {
    let got = run_identity::run_path_with(
        &fixture_keys_of(),
        &tenant(),
        case["segment"].as_str().expect("segment"),
        text(&case["principal_ref"]),
        int(&case["now"]),
    );
    let e = &case["expect"];
    match (e["result"].as_str().expect("result"), got) {
        ("handle", RunPath::Handle(root)) | ("raw_root", RunPath::RawRoot(root)) => {
            eq("root", Some(root.as_str()), text(&e["root"]))
        }
        ("refused", RunPath::Mismatch) => eq(
            "status",
            run_identity::RUN_PATH_MISMATCH_STATUS.as_u16() as i64,
            int(&e["status"]),
        ),
        ("not_found", RunPath::NotAHandle) => Ok(()),
        (want, got) => Err(format!("want {want}, got {got:?}")),
    }
}

/// An opening: its status and code, the refused row's subtype and
/// `error_type` (the route's order and its rows are pinned against a real
/// database in the integration suite), and a successful opening's handle
/// and body.
fn open_run(case: &Value) -> Outcome {
    let e = &case["expect"];
    // The opening's charge against the principal ceilings: the dimensions
    // an opening admits, on the in-memory twin, from the case's counts.
    // A refusal before them (the principal, the seam) leaves them unasked.
    let reached = matches!(int(&e["status"]), 201 | 429);
    if reached && (!case["new_runs"].is_null() || !case["open_runs"].is_null()) {
        opening_ceilings(case)?;
        if e["subtype"].is_string() {
            return Ok(());
        }
    }
    // A principal holding a delegated floor opens at it: the handle's `dep`
    // and the opening row's depth are the floor the opening reads (an
    // opening binds nothing; the integration suite opens through the route).
    let floor = opening_floor(case)?;
    let status = int(&e["status"]);
    let refusal = if case["principal_ref"].is_null() {
        Some(RunIdentityRefusal::PrincipalRequired)
    } else if !case["body"].is_null() && case["body"].as_object().is_some_and(|b| !b.is_empty()) {
        return eq("status", status, 400).and(eq("row", e["row"].is_null(), true));
    } else {
        match &case["seam"] {
            Value::String(s) if s == "unavailable" => Some(RunIdentityRefusal::of_admission(
                &AdmissionRefusal::Unavailable,
                context_of(RunContextReason::NotAdmitted),
            )),
            Value::Object(seam) => Some(RunIdentityRefusal::of_admission(
                &AdmissionRefusal::Refused {
                    code: Box::leak(
                        seam["code"]
                            .as_str()
                            .expect("code")
                            .to_owned()
                            .into_boxed_str(),
                    ),
                    sentence: seam["sentence"].as_str().expect("s").to_owned(),
                    docs_path: Box::leak(
                        seam["docs_path"]
                            .as_str()
                            .expect("p")
                            .to_owned()
                            .into_boxed_str(),
                    ),
                },
                context_of(RunContextReason::NotAdmitted),
            )),
            _ => None,
        }
    };
    let row = &e["row"];
    if let Some(refusal) = refusal {
        eq("status", i64::from(refusal.status().as_u16()), status)?;
        eq("code", Some(refusal.code()), text(&e["code"]))?;
        eq(
            "row type",
            row["proxy_type"].as_str(),
            Some(run_identity::OPENING_PROXY_TYPE),
        )?;
        eq(
            "row subtype",
            row["proxy_subtype"].as_str(),
            Some(run_identity::REFUSED_OPENING_SUBTYPE),
        )?;
        eq(
            "row error_type",
            row["error_type"].as_str(),
            Some(refusal.error_type()),
        )?;
        return eq(
            "row source",
            row["source"].as_str(),
            Some(run_identity::OPENING_SOURCE_GATEWAY),
        );
    }
    eq("status", status, 201)?;
    let handle = e["headers"]["X-Brutor-Run-Id"].as_str().expect("handle");
    eq("body run", e["body"]["run"].as_str(), Some(handle))?;
    let now = int(&case["now"]);
    let by = text(&case["opened_by"]).unwrap_or(run_identity::opened_by::API);
    let check = run_identity::verify_with(
        &fixture_keys_of(),
        &tenant(),
        handle,
        text(&case["principal_ref"]),
        now,
    );
    let HandleCheck::Valid(v) = check else {
        return Err(format!("{check:?}"));
    };
    eq(
        "root",
        v.root.to_string().as_str(),
        case["root"].as_str().expect("root"),
    )?;
    eq("exp", v.exp, now + run_identity::RUN_OPEN_UNUSED_TTL_SECS)?;
    eq("dep", i64::from(v.dep), floor)?;
    eq("row depth", int(&e["row"]["delegation_depth"]), floor)?;
    eq("by", v.by.as_str(), by)?;
    eq("sys", v.sys.as_deref(), text(&case["ai_system_id"]))?;
    eq("dep", i64::from(v.dep), int(&row["delegation_depth"]))?;
    eq(
        "row type",
        row["proxy_type"].as_str(),
        Some(run_identity::OPENING_PROXY_TYPE),
    )?;
    eq(
        "row subtype",
        row["proxy_subtype"].as_str(),
        Some(run_identity::OPENING_SUBTYPE),
    )?;
    eq(
        "row source",
        row["source"].as_str(),
        run_identity::opening_source(by),
    )?;
    eq(
        "row continuity",
        row["trace_continuity"].as_str(),
        Some("minted"),
    )
}

/// The principal ceilings of an opening ([`open_run`]): the case's new and
/// open runs put in place, then the opening's own admission
/// (`run_budget::new_runs_dim_for`, `open_runs_dim_for` with the unused
/// lifetime), as `run_identity`'s opening admits them.
fn opening_ceilings(case: &Value) -> Outcome {
    use brutor_gateway_core::services::cache::usage_state::{Shape, UsageState};
    use brutor_gateway_core::services::limits;
    use brutor_gateway_core::services::run_budget::OpenEntry;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let usage = UsageState::new(None);
    let principal = case["principal_ref"].as_str().expect("a principal");
    let tenant = tenant();
    let mut caps = run_budget::RunCaps::default();
    if let Some(n) = case["new_runs"].as_object() {
        caps.principal.new_runs.max = n["max"].as_i64().expect("max");
    }
    if let Some(o) = case["open_runs"].as_object() {
        caps.principal.max_open_runs = o["max"].as_i64().expect("max");
    }
    let root = case["root"].as_str().expect("root");
    rt.block_on(async {
        let fill = |entry: Option<OpenEntry>, count: i64| {
            let usage = &usage;
            let tenant = &tenant;
            let caps = caps;
            async move {
                for i in 0..count {
                    let run = format!("earlier-{i}");
                    let dim = match entry {
                        None => run_budget::new_runs_dim_for(&caps, tenant, principal, &run),
                        Some(entry) => {
                            run_budget::open_runs_dim_for(&caps, tenant, principal, &run, entry)
                        }
                    };
                    limits::admit(usage, None, vec![dim], Shape::count())
                        .await
                        .map_err(|e| e.to_string())?
                        .map_err(|_| "the case's counts do not fit its maxima".to_string())?;
                }
                Ok::<(), String>(())
            }
        };
        let count = |v: &Value| v["count"].as_i64().unwrap_or(0);
        fill(None, count(&case["new_runs"])).await?;
        fill(Some(OpenEntry::Start), count(&case["open_runs"])).await?;
        let dims = vec![
            run_budget::new_runs_dim_for(&caps, &tenant, principal, root),
            run_budget::open_runs_dim_for(&caps, &tenant, principal, root, OpenEntry::Opening),
        ];
        let e = &case["expect"];
        match limits::admit(&usage, None, dims, Shape::count())
            .await
            .map_err(|err| err.to_string())?
        {
            Ok(_) => {
                eq("status", int(&e["status"]), 201)?;
                let now = brutor_gateway_core::services::cache::usage_state::now_ms_for_tests();
                let expiry = usage
                    .open_run_expiry(&tenant, principal, root, now)
                    .await
                    .map_err(|err| err.to_string())?
                    .ok_or("the opening holds no open entry")?;
                let left = expiry - now;
                check(
                    (run_identity::RUN_OPEN_UNUSED_TTL_SECS * 1000 - 5_000
                        ..=run_identity::RUN_OPEN_UNUSED_TTL_SECS * 1000)
                        .contains(&left),
                    || format!("the open entry lives {left} ms"),
                )
            }
            Err(refused) => {
                let refusal = brutor_gateway_core::services::run_controls::refusal_of(&refused)
                    .ok_or("a refusal of no principal ceiling")?;
                eq(
                    "status",
                    i64::from(refusal.status().as_u16()),
                    int(&e["status"]),
                )?;
                eq("subtype", Some(refusal.subtype()), text(&e["subtype"]))?;
                eq(
                    "row subtype",
                    Some(refusal.subtype()),
                    text(&e["row"]["proxy_subtype"]),
                )?;
                if let Some(term) = text(&e["term"]) {
                    eq("term", refusal.reason(), "too_many_open_runs")?;
                    check(refusal.message().contains(term), || refusal.message())?;
                }
                Ok(())
            }
        }
    })
}

fn vocabulary(case: &Value) -> Outcome {
    let value = case["value"].as_str().expect("value");
    let e = &case["expect"];
    match case["kind"].as_str() {
        Some("opened_by") => {
            eq(
                "valid",
                run_identity::is_opened_by(value),
                e["valid"].as_bool().expect("v"),
            )?;
            eq(
                "extension may open",
                run_identity::extension_may_open_as(value),
                e["extension_may_open"].as_bool().expect("x"),
            )
        }
        Some("admission_code") => eq(
            "valid",
            run_identity::is_admission_code(value),
            e["valid"].as_bool().expect("v"),
        ),
        other => Err(format!("kind {other:?}")),
    }
}

fn context_of(reason: RunContextReason) -> RunContext {
    RunContext {
        reason,
        ai_system_id: Some("sys-loans".into()),
        ai_system_name: Some("Loan Pre-screening".into()),
        group_id: Some("rg-screening".into()),
        group_name: Some("Screening".into()),
        run_continuity: Some("required_for_protected".into()),
        action: Some("get_credit_report".into()),
        presented: Continuity::Minted,
    }
}

fn refusal(case: &Value) -> Outcome {
    let c = &case["context"];
    let presented = match c["presented"].as_str() {
        Some("handle") => Continuity::Handle,
        Some("chain") => Continuity::Chain,
        Some("asserted") => Continuity::Asserted,
        _ => Continuity::Minted,
    };
    let context = |reason| RunContext {
        reason,
        ai_system_id: text(&c["ai_system_id"]).map(str::to_owned),
        ai_system_name: text(&c["ai_system_name"]).map(str::to_owned),
        group_id: text(&c["group_id"]).map(str::to_owned),
        group_name: text(&c["group_name"]).map(str::to_owned),
        run_continuity: text(&c["run_continuity"]).map(str::to_owned),
        action: text(&c["action"]).map(str::to_owned),
        presented,
    };
    let r = match case["reason"].as_str().expect("reason") {
        "protected_action" => {
            RunIdentityRefusal::Context(Box::new(context(RunContextReason::ProtectedAction)))
        }
        "continuity_required" => {
            RunIdentityRefusal::Context(Box::new(context(RunContextReason::ContinuityRequired)))
        }
        "principal_mismatch" => {
            RunIdentityRefusal::Context(Box::new(context(RunContextReason::PrincipalMismatch)))
        }
        "ai_system_mismatch" => {
            RunIdentityRefusal::Context(Box::new(context(RunContextReason::AiSystemMismatch)))
        }
        "not_admitted" => {
            let seam = &c["seam"];
            RunIdentityRefusal::of_admission(
                &AdmissionRefusal::Refused {
                    code: Box::leak(
                        seam["code"]
                            .as_str()
                            .expect("code")
                            .to_owned()
                            .into_boxed_str(),
                    ),
                    sentence: seam["sentence"].as_str().expect("s").to_owned(),
                    docs_path: Box::leak(
                        seam["docs_path"]
                            .as_str()
                            .expect("p")
                            .to_owned()
                            .into_boxed_str(),
                    ),
                },
                context(RunContextReason::NotAdmitted),
            )
        }
        "admission_unavailable" => RunIdentityRefusal::AdmissionUnavailable,
        "principal_required" => RunIdentityRefusal::PrincipalRequired,
        "delegation_target_unbound" => RunIdentityRefusal::DelegationTargetUnbound {
            target: "fraud-screener".into(),
        },
        other => return Err(format!("reason {other}")),
    };
    let e = &case["expect"];
    eq("status", i64::from(r.status().as_u16()), int(&e["status"]))?;
    eq("code", r.code(), e["code"].as_str().expect("code"))?;
    if e["message"].is_null() {
        // Status and code only: no sentence, header or member is pinned.
        return Ok(());
    }
    eq(
        "message",
        r.message(),
        e["message"].as_str().expect("m").to_owned(),
    )?;
    eq(
        "run_context",
        r.run_context(),
        Some(e["run_context"].clone()),
    )?;
    let header = e["header"]["Brutor-Run-Context"].as_str();
    eq("header", r.header_value(), header)?;
    let envelope = r.refusal();
    eq(
        "openai type",
        Some(envelope.openai_type()),
        text(&e["openai_type"]),
    )?;
    eq(
        "google status",
        Some(envelope.google_status()),
        text(&e["google_status"]),
    )?;
    // Every family carries it: OpenAI-shaped, Anthropic, google.rpc, coded.
    let mut openai = serde_json::json!({"error": {"message": r.message()}});
    refusal_envelope::attach(&mut openai, &envelope);
    eq(
        "openai member",
        Some(&openai["error"]["run_context"]),
        Some(&e["run_context"]),
    )?;
    eq(
        "openai code",
        openai["error"]["code"].as_str(),
        Some(r.code()),
    )?;
    let mut google = serde_json::json!({"error": {"code": 400, "status": "X", "message": r.message(), "details": []}});
    refusal_envelope::attach(&mut google, &envelope);
    eq(
        "google status",
        google["error"]["status"].as_str(),
        text(&e["google_status"]),
    )?;
    eq(
        "google detail",
        google["error"]["details"][0]["@type"].as_str(),
        Some(run_identity::RUN_CONTEXT_DETAIL_TYPE),
    )
}

fn continuity_value(v: &Value) -> RunContinuity {
    RunContinuity::parse(v.as_str().expect("a continuity value"))
}

fn continuity(case: &Value) -> Outcome {
    let e = &case["expect"];
    let got = if case["readable"].as_bool() == Some(false) {
        run_continuity::EffectiveContinuity::fail_closed()
    } else {
        let nodes: Vec<ContinuityNode<'_>> = case["chain"]
            .as_array()
            .expect("a chain")
            .iter()
            .map(|n| ContinuityNode {
                id: n["id"].as_str().expect("id"),
                is_ai_system: n["is_ai_system"].as_bool().expect("is_ai_system"),
                stage: n["stage"].as_str(),
                stored: continuity_value(&n["stored"]),
                has_enforce_rule: n["has_enforce_rule"].as_bool().expect("rule"),
            })
            .collect();
        run_continuity::effective(&nodes)
    };
    eq("effective", got.value, continuity_value(&e["effective"]))?;
    let source = got.source.map(|s| match s {
        ContinuitySource::Setting { group_id } => ("setting".to_owned(), group_id),
        ContinuitySource::ProductionDefault { group_id } => {
            ("production_default".to_owned(), group_id)
        }
    });
    let want = e["source"].as_object().map(|o| {
        (
            o["kind"].as_str().expect("kind").to_owned(),
            o["group_id"].as_str().expect("group").to_owned(),
        )
    });
    eq("source", source, want)
}

fn ceiling(case: &Value) -> Outcome {
    // The principal ceilings are always on: the effective continuity
    // changes nothing.
    let caps = run_budget::RunCaps::from_envelope(Some(&case["envelope"]));
    let p = caps.principal;
    let e = &case["expect"];
    let pair = |value: i64, source: run_budget::CeilingSource| {
        (Some(value), Some(source.as_str().to_owned()))
    };
    let want = |term: &str| {
        (
            e[term]["value"].as_i64(),
            e[term]["source"].as_str().map(str::to_owned),
        )
    };
    eq(
        "max_new_runs_per_window",
        pair(p.new_runs.max, p.new_runs_source),
        want("max_new_runs_per_window"),
    )?;
    eq(
        "new_runs_window_seconds",
        pair(p.new_runs.window_secs as i64, p.window_source),
        want("new_runs_window_seconds"),
    )?;
    eq(
        "max_open_runs_per_principal",
        pair(p.max_open_runs, p.open_runs_source),
        want("max_open_runs_per_principal"),
    )
}

fn step_kind(v: &Value) -> StepKind {
    match v.as_str() {
        Some("model_call") => StepKind::ModelCall,
        Some("part_of_action") => StepKind::PartOfAction,
        _ => StepKind::Action,
    }
}

fn presented(v: &Value) -> Continuity {
    match v.as_str() {
        Some("handle") => Continuity::Handle,
        Some("chain") => Continuity::Chain,
        Some("asserted") => Continuity::Asserted,
        _ => Continuity::Minted,
    }
}

fn data_scope_of(v: &Value) -> Option<data_scope::Config> {
    let o = v.as_object()?;
    Some(data_scope::Config {
        mode: o["mode"].as_str().expect("mode").to_owned(),
        on_unbound_deny: true,
        keys: Vec::new(),
        rules: o["rules"]
            .as_array()
            .expect("rules")
            .iter()
            .map(|r| data_scope::Rule {
                tool: r.as_str().expect("tool").to_owned(),
                argument: "id".into(),
                key: "customer".into(),
            })
            .collect(),
        unscoped_tools: Vec::new(),
    })
}

fn protected(case: &Value) -> Outcome {
    let config = data_scope_of(&case["data_scope"]);
    let subject = run_continuity::StepSubject {
        ai_system_id: Some("sys-1".into()),
        ai_system_name: None,
        group_name: None,
        effective: run_continuity::EffectiveContinuity {
            value: continuity_value(&case["effective"]),
            source: None,
        },
        data_scope: Ok(std::sync::Arc::new(config)),
        // The run identity cases: no run policy (the run policies' rows
        // are in their own fixture, `protected_cases_run_policy`).
        run_policies: Ok(None),
    };
    let kind = step_kind(&case["kind"]);
    let name = case["data_scope_name"].as_str();
    // The shared cases' callers without a principal are the platform's own
    // service key, the one such caller the run step lets through.
    let caller = if case["principal_ref"].is_null() {
        CallerClass::PlatformService
    } else {
        CallerClass::Principal
    };
    let is_protected = subject.protects(name, None, kind);
    let e = &case["expect"];
    eq(
        "protected",
        is_protected,
        e["protected"].as_bool().expect("p"),
    )?;
    let refuse = run_continuity::judge(
        subject.effective.value,
        caller,
        is_protected,
        presented(&case["continuity"]),
    )
    .map(|r| r.as_str().to_owned());
    eq("refuse", refuse, e["refuse"].as_str().map(str::to_owned))
}

fn open_set(case: &Value) -> Outcome {
    use brutor_gateway_core::services::cache::usage_state::{
        Admission, Dim, OpenMode, Shape, UsageState, Verdict,
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let usage = UsageState::new(None);
    let (tenant, principal) = ("t-fixture", "agent:a1");
    let key = UsageState::open_runs_key(tenant, principal);
    let max = int(&case["max"]);
    let ttl_ms = int(&case["ttl_s"]) * 1000;
    let unused_ms = int(&case["unused_ttl_s"]) * 1000;
    rt.block_on(async {
        for (i, op) in case["ops"].as_array().expect("ops").iter().enumerate() {
            let root = op["root"].as_str().expect("root");
            let now = int(&op["now_ms"]);
            let admitted = match op["op"].as_str().expect("op") {
                "release" => {
                    usage
                        .close_open_run(tenant, principal, root)
                        .await
                        .map_err(|e| e.to_string())?;
                    true
                }
                kind => {
                    let (ttl, mode) = match kind {
                        "open" => (unused_ms, OpenMode::Enter),
                        "start" => (ttl_ms, OpenMode::Enter),
                        _ => (ttl_ms, OpenMode::Refresh),
                    };
                    let adm = Admission {
                        hold_id: None,
                        dims: vec![Dim::open(key.clone(), root.to_owned(), max, ttl, mode)],
                        shape: Shape::count(),
                    };
                    matches!(
                        usage.admit_at(&adm, now).await.map_err(|e| e.to_string())?,
                        Verdict::Admitted { .. }
                    )
                }
            };
            eq(
                &format!("op {i} admitted"),
                admitted,
                op["admitted"].as_bool().expect("a"),
            )?;
            let card = usage
                .open_runs_at(tenant, principal, now)
                .await
                .map_err(|e| e.to_string())?;
            eq(&format!("op {i} card"), card, int(&op["card"]))?;
            let expiry = usage
                .open_run_expiry(tenant, principal, root, now)
                .await
                .map_err(|e| e.to_string())?;
            let want = op["expiry_ms"].as_i64();
            // A refused op leaves the root out; a release removes it.
            if want.is_some() || !admitted || op["op"] == "release" {
                eq(&format!("op {i} expiry"), expiry, want)?;
            }
        }
        Ok(())
    })
}

fn booking(case: &Value) -> Outcome {
    let parts = &case["parts"];
    let part = |name: &str| parts[name].as_str().expect("part");
    let (surface, action) = match case["surface"].as_str().expect("surface") {
        "mcp" => (
            Some(BookingSurface::Mcp),
            run_budget::canonical_action(BookingSurface::Mcp, part("server"), Some(part("tool"))),
        ),
        "system" => (
            Some(BookingSurface::System),
            run_budget::canonical_action(BookingSurface::System, part("tool"), None),
        ),
        "skill" => (
            Some(BookingSurface::Skill),
            run_budget::canonical_action(BookingSurface::Skill, part("skill"), None),
        ),
        "a2a" => (
            Some(BookingSurface::A2a),
            run_budget::canonical_action(BookingSurface::A2a, part("card"), None),
        ),
        "llm" => (None, format!("llm:{}", part("model"))),
        other => return Err(format!("surface {other}")),
    };
    let e = &case["expect"];
    eq(
        "action",
        action.as_str(),
        e["action"].as_str().expect("action"),
    )?;
    eq("bytes", action.len() as i64, int(&e["action_bytes"]))?;
    let caps = run_budget::RunCaps {
        max_actions: case["max_actions_per_run"].as_i64(),
        ..Default::default()
    };
    let (tenant, run) = ("t", "r");
    let prefix = format!("brutor:run:{tenant}:{run}:");
    let mut counters = Vec::new();
    if step_kind(&case["kind"]) == StepKind::Action {
        let surface = surface.expect("an action has a surface");
        let mut dims = vec![run_budget::action_dim_for(&caps, tenant, run)];
        dims.extend(run_budget::booking_dims_for(tenant, run, surface, &action));
        for d in dims {
            let DimKind::Counter { key, limit, .. } = &d.dim.kind else {
                return Err("not a counter".into());
            };
            counters.push(serde_json::json!({
                "field": key.strip_prefix(&prefix).expect("the run's key"),
                "limit": limit,
            }));
        }
    }
    eq("counters", Value::Array(counters), e["counters"].clone())
}

fn run_facts(case: &Value) -> Outcome {
    let rows = case["rows"].as_array().expect("rows");
    let steps = Value::Array(
        rows.iter()
            .map(|r| {
                serde_json::json!([
                    r["credential_kind"],
                    Value::Null,
                    r["credential_ref"],
                    r["actor_agent_id"],
                    r["proxy_subtype"]
                ])
            })
            .collect(),
    );
    let rollup = run_ledger::CredentialRollup::of(&steps);
    let count = run_ledger::credential_step_count(&steps);
    let e = &case["expect"];
    eq("steps", count as i64, int(&e["steps"]))?;
    eq(
        "credential_mixed",
        rollup.mixed.unwrap_or(false),
        e["credential_mixed"].as_bool().expect("m"),
    )?;
    eq(
        "credential_refs",
        rollup.refs.unwrap_or_else(|| Value::Array(Vec::new())),
        e["credential_refs"].clone(),
    )?;
    let first = &rows[0];
    eq(
        "first_principal",
        run_identity::principal_of_row(
            first["actor_agent_id"].as_str(),
            first["credential_kind"].as_str(),
            first["credential_ref"].as_str(),
        ),
        text(&e["first_principal"]).map(str::to_owned),
    )?;
    // A run that took no step since its opening goes idle at the unused
    // lifetime; every other at its system's window (the shared cases state
    // a run's lifetime for it).
    eq(
        "idle_after_s",
        run_ledger::idle_window_of(count == 0, run_identity::RUN_TTL_SECS),
        int(&e["idle_after_s"]),
    )
}

// ---------------------------------------------------------------------------
// The test
// ---------------------------------------------------------------------------

#[test]
fn the_copy_is_the_recorded_file() {
    let digest = hex::encode(sha2::Sha256::digest(FIXTURE.as_bytes()));
    assert_eq!(
        digest, FIXTURE_SHA256,
        "the core copy differs from the recorded file"
    );
    let f = fixture();
    let listed: BTreeSet<&str> = SECTIONS.iter().map(|(s, _)| *s).collect();
    let present: BTreeSet<&str> = f
        .as_object()
        .expect("an object")
        .iter()
        .filter(|(_, v)| v.is_array())
        .map(|(k, _)| k.as_str())
        .collect();
    assert_eq!(listed, present, "every section is listed");
    let mut total = 0;
    for (section, count) in SECTIONS {
        assert_eq!(
            f[*section].as_array().map(Vec::len),
            Some(*count),
            "{section}"
        );
        total += count;
    }
    assert_eq!(total, 397);
}

#[test]
fn the_fixture_constants_are_the_code_constants() {
    let c = constants();
    assert_eq!(c["handle_prefix"], run_identity::HANDLE_PREFIX);
    assert_eq!(c["handle_version"], run_identity::HANDLE_VERSION);
    assert_eq!(
        c["hkdf_info_prefix"].as_str().map(str::as_bytes),
        Some(run_identity::HANDLE_KEY_CONTEXT_PREFIX)
    );
    assert_eq!(c["pad_block"], run_identity::PAD_BLOCK);
    assert_eq!(c["max_plaintext_len"], run_identity::MAX_HANDLE_PLAINTEXT);
    assert_eq!(c["min_sealed_len"], run_identity::MIN_SEALED_LEN);
    assert_eq!(c["max_sealed_len"], run_identity::MAX_SEALED_LEN);
    assert_eq!(c["max_dep"], run_identity::MAX_DEP);
    assert_eq!(c["ttl_s"], run_identity::RUN_TTL_SECS);
    assert_eq!(c["unused_ttl_s"], run_identity::RUN_OPEN_UNUSED_TTL_SECS);
    assert_eq!(c["max_handle_len"], run_identity::MAX_HANDLE_LEN);
    assert_eq!(c["max_run_id_len"], run_identity::MAX_ASSERTED_RUN_ID_LEN);
    assert_eq!(
        c["max_session_id_len"],
        run_identity::MAX_ASSERTED_SESSION_ID_LEN
    );
    assert_eq!(c["skew_s"], run_identity::SKEW_SECS);
}

#[test]
fn every_section_runs_and_pending_only_shrinks() {
    let f = fixture();
    let sections: BTreeSet<&str> = SECTIONS.iter().map(|(s, _)| *s).collect();
    for entry in PENDING {
        let section = entry.split('/').next().expect("a section");
        assert!(
            sections.contains(section),
            "PENDING names no section: {entry}"
        );
        if let Some(name) = entry.split_once('/').map(|(_, n)| n) {
            assert!(
                f[section]
                    .as_array()
                    .expect("cases")
                    .iter()
                    .any(|c| c["name"] == name),
                "PENDING names no case: {entry}"
            );
        }
    }
    let by_name = |section: &str| -> BTreeMap<String, Value> {
        f[section]
            .as_array()
            .expect("cases")
            .iter()
            .filter_map(|c| c["name"].as_str().map(|n| (n.to_owned(), c.clone())))
            .collect()
    };
    let mut roots = BTreeMap::new();
    let resolutions = by_name("resolution_cases");
    let mut ran = BTreeSet::new();
    let mut failures = Vec::new();
    let mut now_passing = Vec::new();
    for (section, _) in SECTIONS {
        let runner: Option<Runner> = match *section {
            "row_principal_cases" => Some(Box::new(|c, _| row_principal(c))),
            "asserted_root_cases" => Some(Box::new(|c, _| asserted_root(c))),
            "asserted_session_cases" => Some(Box::new(|c, _| asserted_session(c))),
            "handle_issue_cases" => Some(Box::new(|c, _| handle_issue(c))),
            "handle_verify_cases" => Some(Box::new(|c, _| handle_verify(c))),
            "handle_inspect_cases" => Some(Box::new(|c, _| handle_inspect(c))),
            "resolution_cases" => Some(Box::new(|c, r| resolution(c, &resolutions, r))),
            "stamp_cases" => Some(Box::new(|c, _| stamp(c))),
            "run_path_cases" => Some(Box::new(|c, _| run_path(c))),
            "open_run_cases" => Some(Box::new(|c, _| open_run(c))),
            "vocabulary_cases" => Some(Box::new(|c, _| vocabulary(c))),
            "refusal_cases" => Some(Box::new(|c, _| refusal(c))),
            "continuity_cases" => Some(Box::new(|c, _| continuity(c))),
            "ceiling_cases" => Some(Box::new(|c, _| ceiling(c))),
            "protected_cases" => Some(Box::new(|c, _| protected(c))),
            "open_set_cases" => Some(Box::new(|c, _| open_set(c))),
            "booking_cases" => Some(Box::new(|c, _| booking(c))),
            "run_facts_cases" => Some(Box::new(|c, _| run_facts(c))),
            "depth_cases" => Some(Box::new(|c, _| depth(c))),
            _ => None,
        };
        let Some(runner) = runner else {
            assert!(
                PENDING.contains(section)
                    || IN_CRATE.contains(section)
                    || IN_INTEGRATION.contains(section),
                "{section}: no runner here, not run in the crate, not pending"
            );
            continue;
        };
        assert!(
            !PENDING.contains(section),
            "{section} runs: take it off PENDING"
        );
        ran.insert(*section);
        for (i, case) in f[*section].as_array().expect("cases").iter().enumerate() {
            let name = case["name"]
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| format!("#{i}"));
            let key = format!("{section}/{name}");
            let pending = PENDING.contains(&key.as_str());
            match (runner(case, &mut roots), pending) {
                (Ok(()), true) => now_passing.push(key),
                (Err(e), false) => failures.push(format!("{key}: {e}")),
                _ => {}
            }
        }
    }
    assert!(
        failures.is_empty(),
        "failing cases:\n{}",
        failures.join("\n")
    );
    assert!(
        now_passing.is_empty(),
        "these pass now; take them off PENDING:\n{}",
        now_passing.join("\n")
    );
    for section in IN_CRATE {
        assert!(sections.contains(section), "{section}");
    }
}

// ---------------------------------------------------------------------------
// Delegation depth from verified state
// ---------------------------------------------------------------------------

/// The principal the depth cases act as, and the target a delegating case
/// forwards to.
const DEPTH_PRINCIPAL: &str = "agent:c";
const DEPTH_TARGET: &str = "agent:d";

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
}

/// Bind `principal` in `root` at `depth` so the binding lapses
/// `expires_in_s` after `now_ms` (gone when that is 0 or less).
async fn bind_floor(
    usage: &brutor_gateway_core::services::cache::usage_state::UsageState,
    tenant: &str,
    principal: &str,
    root: &str,
    depth: u32,
    expires_in_s: i64,
    now_ms: i64,
) -> Result<(), String> {
    use brutor_gateway_core::services::cache::usage_state::depth_floor::FloorBinding;
    // Bound one second earlier for one second more: the binding's expiry
    // is now + expires_in_s.
    let ttl = u64::try_from(expires_in_s + 1).unwrap_or(0);
    usage
        .depth_floor_step(
            tenant,
            principal,
            root,
            FloorBinding::Bind(depth),
            ttl,
            now_ms - 1000,
        )
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// The floor an opening reads, from the case's `delegated_floor`, through
/// the store's own read.
fn opening_floor(case: &Value) -> Result<i64, String> {
    use brutor_gateway_core::services::cache::usage_state::UsageState;
    use brutor_gateway_core::services::cache::usage_state::depth_floor::FloorBinding;
    let floor = int(&case["delegated_floor"]);
    let Some(principal) = text(&case["principal_ref"]) else {
        return Ok(0);
    };
    let usage = UsageState::new(None);
    let now_ms = int(&case["now"]) * 1000;
    runtime().block_on(async {
        if floor > 0 {
            bind_floor(
                &usage,
                "t-fixture",
                principal,
                "r-delegation",
                floor as u32,
                3600,
                now_ms,
            )
            .await?;
        }
        usage
            .depth_floor_step(
                "t-fixture",
                principal,
                "",
                FloorBinding::ReadOnly,
                86_400,
                now_ms,
            )
            .await
            .map(i64::from)
            .map_err(|e| e.to_string())
    })
}

/// One depth case: the presented context and the principal's floor on the
/// store (in memory: the shared store's atomicity is the integration
/// suite's), the effective depth and its source, the limits in their order
/// (the run's envelope, the grant, the group chain limit at the fork, the
/// unbound target), and the bindings the step writes.
fn depth(case: &Value) -> Outcome {
    use brutor_gateway_core::services::agent_authz::{
        self, Decision, Grant, Request, StoredGrant, ToolRisk,
    };
    use brutor_gateway_core::services::cache::usage_state::depth_floor::FloorBinding;
    use brutor_gateway_core::services::cache::usage_state::{RunUsage, UsageState};
    use run_identity::DepthSource;
    let e = &case["expect"];
    let tenant = "t-fixture";
    let now_ms = int(&case["now"]) * 1000;
    let run_root = case["run_root"].as_str().expect("run_root");
    let limits = &case["limits"];
    let limit = |name: &str| limits.get(name).and_then(Value::as_i64);
    if case["floor"] == "unavailable" {
        // The step is refused as every run-state admission it cannot read:
        // the refusal the resolution answers with when the store fails
        // (pinned against a stopped store in the integration suite).
        let refusal = RunIdentityRefusal::RunStateUnavailable;
        eq(
            "status",
            i64::from(refusal.status().as_u16()),
            int(&e["refuse"]["status"]),
        )?;
        return eq("code", Some(refusal.code()), text(&e["refuse"]["code"]));
    }
    let presented = &case["presented"];
    let kind = presented["kind"].as_str().expect("kind");
    let (presented_depth, source) = match kind {
        "chain" => (int(&presented["depth"]) as u32, DepthSource::Chain),
        "handle" => (int(&presented["depth"]) as u32, DepthSource::Handle),
        "asserted" | "minted" | "client_dropped" | "sig_failed" | "expired_handle" => {
            (0, DepthSource::Root)
        }
        other => return Err(format!("kind {other}")),
    };
    let usage = UsageState::new(None);
    let rt = runtime();
    rt.block_on(async {
        for m in case["floor"].as_array().expect("floor") {
            bind_floor(
                &usage,
                tenant,
                DEPTH_PRINCIPAL,
                m["root"].as_str().expect("root"),
                int(&m["depth"]) as u32,
                int(&m["expires_in_s"]),
                now_ms,
            )
            .await?;
        }
        // The floor the step reads: read only. Nothing is written until the
        // step is admitted (a refused step never raises the floor); the
        // writes of an admitted step are the fixture's `floor_writes`.
        let before = usage
            .depth_floor_binding(tenant, DEPTH_PRINCIPAL, run_root, now_ms)
            .await
            .map_err(|e| e.to_string())?;
        let floor = usage
            .depth_floor_step(
                tenant,
                DEPTH_PRINCIPAL,
                run_root,
                FloorBinding::ReadOnly,
                86_400,
                now_ms,
            )
            .await
            .map_err(|e| e.to_string())?;
        let (effective, source) = run_identity::effective_depth(presented_depth, source, floor);
        eq(
            "effective_depth",
            i64::from(effective),
            int(&e["effective_depth"]),
        )?;
        eq(
            "depth_source",
            Some(source.as_str()),
            text(&e["depth_source"]),
        )?;
        let delegating = case["delegating"].as_bool().unwrap_or(false);
        let fork = delegating.then(|| effective + 1);
        eq("fork_depth", fork.map(i64::from), e["fork_depth"].as_i64())?;
        // The limits, in their order.
        let mut refused: Option<String> = None;
        if let Some(max) = limit("envelope_max_depth") {
            let caps = run_budget::RunCaps {
                max_depth: Some(max),
                ..Default::default()
            };
            if let Some(block) = run_budget::evaluate(&caps, &RunUsage::default(), effective) {
                eq(
                    "envelope term",
                    block.term,
                    run_budget::TERM_MAX_DEPTH_PER_RUN,
                )?;
                refused = Some("envelope_max_depth".into());
            }
        }
        if refused.is_none()
            && let Some(max) = limit("grant_max_depth")
        {
            let grants = [Grant::from_stored(StoredGrant {
                id: "g-depth".into(),
                revision: Some(1),
                action_type: "a2a_call".into(),
                target: "*".into(),
                effect: "allow".into(),
                enabled: true,
                expires_at: None,
                constraints: Some(serde_json::json!({"max_delegation_depth": max})),
            })];
            let req = Request {
                action_type: "a2a_call",
                target: "the-target",
                now_unix: int(&case["now"]),
                default_deny: true,
                rg_decision: None,
                depth: effective,
                tool_risk: &ToolRisk::NotATool,
            };
            let outcome = agent_authz::judge(&grants, req, agent_authz::Counters::Preview).await;
            if outcome.decision == Decision::Deny {
                check(outcome.reason.contains("delegation depth"), || {
                    outcome.reason.clone()
                })?;
                refused = Some("grant_max_depth".into());
            }
        }
        if refused.is_none()
            && let (Some(max), Some(fork)) = (limit("group_chain_max"), fork)
            && i64::from(fork) > max
        {
            refused = Some("group_chain_max".into());
        }
        let mut code: Option<RunIdentityRefusal> = None;
        if refused.is_none() && delegating {
            let any_limit = ["envelope_max_depth", "grant_max_depth", "group_chain_max"]
                .iter()
                .any(|l| limit(l).is_some());
            if case["target_bound"] == Value::Bool(false) && any_limit {
                code = Some(RunIdentityRefusal::DelegationTargetUnbound {
                    target: "the-target".into(),
                });
            }
        }
        match (&e["refuse"], refused, code) {
            (Value::Null, None, None) => {}
            (want, Some(limit), None) => {
                eq("refused by", Some(limit.as_str()), text(&want["limit"]))?
            }
            (want, None, Some(r)) => {
                eq(
                    "status",
                    i64::from(r.status().as_u16()),
                    int(&want["status"]),
                )?;
                eq("code", Some(r.code()), text(&want["code"]))?;
                check(r.sentence().contains("the-target"), || r.sentence())?;
            }
            (want, got, code) => return Err(format!("refuse: want {want}, got {got:?} {code:?}")),
        }
        // The floor writes are derived from the gateway's own rules, never
        // read from the fixture: what an admitted step binds
        // (`run_identity::depth_binding` of the step's resolution) and the
        // delegation's bound target at the forwarded depth
        // (`RunResolution::forwarded_depth`, what `bind_delegation_target`
        // writes). A refused step writes none. The fixture's `floor_writes`
        // must equal them; each is then written to the store and read back.
        let refused_step = !e["refuse"].is_null();
        let continuity = match kind {
            "chain" => TraceContinuity::Verified,
            "handle" => TraceContinuity::Handle,
            "asserted" => TraceContinuity::ClientAsserted,
            "client_dropped" => TraceContinuity::ClientDropped,
            "sig_failed" => TraceContinuity::SigFailed,
            _ => TraceContinuity::Minted,
        };
        let resolution = run_identity::RunResolution {
            chain: DelegationChain {
                depth: effective,
                ..DelegationChain::root(run_root.parse::<Ulid>().map_err(|e| e.to_string())?)
            },
            current_task_id: Ulid::new(),
            trace_continuity: continuity,
            principal_ref: Some(DEPTH_PRINCIPAL.to_owned()),
            opened_by: "first_call".to_owned(),
            handle_ai_system_id: None,
            starts_run: !matches!(
                continuity,
                TraceContinuity::Handle | TraceContinuity::Verified
            ),
            presented_depth,
            depth_source: source,
            tenant_id: tenant.to_owned(),
            caller: CallerClass::Principal,
        };
        eq(
            "fork_depth",
            fork,
            delegating.then(|| resolution.forwarded_depth()),
        )?;
        let mut derived: Vec<Value> = Vec::new();
        if !refused_step {
            if let Some(b) = run_identity::depth_binding(&resolution) {
                eq(
                    "binding principal",
                    b.principal_ref.as_str(),
                    DEPTH_PRINCIPAL,
                )?;
                derived.push(serde_json::json!({"for": "self", "root": b.root, "depth": b.depth}));
            }
            if delegating && case["target_bound"] == Value::Bool(true) {
                derived.push(serde_json::json!({
                    "for": "target",
                    "root": resolution.root_task_id(),
                    "depth": resolution.forwarded_depth(),
                }));
            }
        }
        eq(
            "floor_writes",
            &Value::Array(derived.clone()),
            &e["floor_writes"],
        )?;
        for w in &derived {
            let who = match w["for"].as_str().expect("for") {
                "self" => DEPTH_PRINCIPAL,
                "target" => DEPTH_TARGET,
                other => return Err(format!("floor write for {other}")),
            };
            let root = w["root"].as_str().expect("root");
            let d = int(&w["depth"]) as u32;
            usage
                .depth_floor_step(tenant, who, root, FloorBinding::Bind(d), 86_400, now_ms)
                .await
                .map_err(|e| e.to_string())?;
            let got = usage
                .depth_floor_binding(tenant, who, root, now_ms)
                .await
                .map_err(|e| e.to_string())?
                .ok_or("the floor write is missing")?;
            let prior = if who == DEPTH_PRINCIPAL && root == run_root {
                before.map_or(d, |(b, _)| b.max(d))
            } else {
                d
            };
            eq("floor write depth", got.0, prior)?;
        }
        if refused_step {
            let after = usage
                .depth_floor_binding(tenant, DEPTH_PRINCIPAL, run_root, now_ms)
                .await
                .map_err(|e| e.to_string())?;
            check(after == before, || {
                "a refused step moved the floor".to_string()
            })?;
            let target = usage
                .depth_floor_binding(tenant, DEPTH_TARGET, run_root, now_ms)
                .await
                .map_err(|e| e.to_string())?;
            check(target.is_none(), || {
                "a refused step bound the target".to_string()
            })?;
        }
        Ok(())
    })
}
