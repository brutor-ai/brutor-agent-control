// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `brutor evidence`: the sealed action records with their statements and
//! inclusion proofs, evidence bundles built through the core, the signing
//! keys an auditor pins, and verification, offline with the linked
//! `brutor-verify` library or by the server's verifier.

use brutor_api::control_plane::types;
use clap::{Arg, ArgAction, ArgMatches};
use serde::Serialize;
use serde_json::{Map, Value, json};

use super::assurance::tenant;
use super::files::{self, read_json, to_value};
use super::paging::{self, Page};
use super::verify::{self, EvidenceVerification, Pins, VerifyFinding};
use crate::error::CliError;
use crate::exit::Exit;
use crate::output::kinds::{KindEntry, List, ListItem};
use crate::output::table::cell;
use crate::registry::{CommandError, CommandGroup, CommandOutput, Context, OutputVariant};
use crate::server_document;

/// The content name of a bundle file.
pub const BUNDLE_CONTENT: &str = "ai.brutor/evidence-bundle/v1";
/// The content name of a keys file.
pub const KEYS_CONTENT: &str = "brutor-evidence-keys";

/// The exit codes of `verify`: a file that does not verify is a failed gate (9).
const VERIFY_EXITS: &[Exit] = &[
    Exit::NotAuthenticated,
    Exit::PermissionDenied,
    Exit::NotFound,
    Exit::Refused,
    Exit::GateFailed,
    Exit::Unavailable,
    Exit::NotAvailable,
];

/// The kinds of this module.
pub fn kinds() -> Vec<KindEntry> {
    vec![
        KindEntry::cli::<EvidenceVerification>(
            "An evidence bundle's verification: every check, every finding with its stable code (`brutor evidence verify`)",
        ),
        KindEntry::cli::<List<EvidenceKey>>(
            "The evidence signing keys of this deployment and tenant, active and retired with their windows (`brutor evidence keys`)",
        ),
        KindEntry::cli::<List<EvidenceRecordItem>>(
            "A page of sealed action records, newest first, without their bodies (`brutor evidence records`)",
        ),
        KindEntry::cli::<EvidenceRecord>(
            "One sealed action record with its body and Signed Statement, as the server sent it (`brutor evidence show`)",
        ),
        KindEntry::cli::<EvidenceRecordProof>(
            "A record's RFC 6962 inclusion proof in the tenant log, as the server sent it (`brutor evidence proof`)",
        ),
    ]
}

/// The group of this module.
pub fn groups() -> Vec<CommandGroup> {
    vec![
        CommandGroup::community(
            "evidence",
            "Evidence bundles, the signing keys to pin, and offline verification",
            command,
            run,
        )
        .with_output_variants(&[OutputVariant {
            path: "keys",
            kind: "ExportedFile",
            when: "With --output-file FILE",
        }])
        .with_outputs(&[
            CommandOutput {
                path: "records",
                kind: "EvidenceRecordList",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "show",
                kind: "EvidenceRecord",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "proof",
                kind: "EvidenceRecordProof",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "bundle",
                kind: "ExportedFile",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "keys",
                kind: "EvidenceKeyList",
                exit_codes: Exit::SERVER,
            },
            CommandOutput {
                path: "verify",
                kind: "EvidenceVerification",
                exit_codes: VERIFY_EXITS,
            },
        ]),
    ]
}

fn output_file(required: bool) -> Arg {
    Arg::new("output-file")
        .short('o')
        .long("output-file")
        .value_name("FILE")
        .required(required)
}

fn record_arg() -> Arg {
    Arg::new("record_id")
        .value_name("RECORD")
        .required(true)
        .help("The record's id (`brutor evidence records`)")
}

fn command() -> clap::Command {
    clap::Command::new("evidence")
        .subcommand_required(true)
        .subcommand(paging::args(
            clap::Command::new("records")
                .about("The sealed action records, newest first")
                .arg(Arg::new("system").long("system").value_name("SYSTEM").help("Only this AI System's"))
                .arg(Arg::new("run").long("run").value_name("ROOT_TASK_ID").help("Only this run's"))
                .arg(Arg::new("verdict").long("verdict").value_name("VERDICT").help("Only this verdict (executed, denied, ...)"))
                .arg(Arg::new("kind").long("kind").value_name("KIND").value_parser(["decide", "fyi"]).help("Only this kind"))
                .arg(Arg::new("surface").long("surface").value_name("SURFACE").help("Only this surface (mcp, a2a, skill, llm, ...)"))
                .arg(Arg::new("since").long("since").value_name("TIME").help("Records at or after (RFC 3339)"))
                .arg(Arg::new("until").long("until").value_name("TIME").help("Records at or before (RFC 3339)")),
        ))
        .subcommand(
            clap::Command::new("show")
                .about("One sealed record with its body and Signed Statement, as the server keeps them")
                .arg(record_arg()),
        )
        .subcommand(
            clap::Command::new("proof")
                .about("A record's RFC 6962 inclusion proof in the tenant log")
                .arg(record_arg())
                .arg(Arg::new("tree-size").long("tree-size").value_name("N")
                    .value_parser(clap::value_parser!(u64).range(1..))
                    .help("Prove against an earlier tree size (default: the log's current size)")),
        )
        .subcommand(
            clap::Command::new("bundle")
                .about("Build an evidence bundle (ai.brutor/evidence-bundle/v1) through the core and write it to a file")
                .arg(Arg::new("system").long("system").value_name("SYSTEM").requires_all(["from", "to"])
                    .help("Every record of this AI System between --from and --to"))
                .arg(Arg::new("from").long("from").value_name("TIME").requires("system")
                    .help("The window's start (RFC 3339)"))
                .arg(Arg::new("to").long("to").value_name("TIME").requires("system")
                    .help("The window's end (RFC 3339)"))
                .arg(Arg::new("run").long("run").value_name("ROOT_TASK_ID")
                    .help("Every record of one run"))
                .arg(Arg::new("record").long("record").value_name("RECORD_ID").action(ArgAction::Append)
                    .help("These records (repeatable)"))
                .group(clap::ArgGroup::new("selector").args(["system", "run", "record"]).required(true))
                .arg(Arg::new("audience").long("audience").value_name("AUDIENCE")
                    .help("Seal a disclosure record naming who receives the bundle (stored as a digest)"))
                .arg(Arg::new("framework").long("framework").value_name("FRAMEWORK")
                    .help("The compliance framework the bundle is for"))
                .arg(Arg::new("closure-depth").long("closure-depth").value_name("N")
                    .value_parser(clap::value_parser!(u8).range(0..=8))
                    .help("How many levels of parent records to include (default: the server's, 1)"))
                .arg(output_file(true).help("Write the bundle to FILE (`-`: stdout, the bundle alone)")),
        )
        .subcommand(paging::args(
            clap::Command::new("keys")
                .about("The evidence signing keys, active and retired with their windows; with -o, a keys file an auditor pins for --offline")
                .arg(output_file(false).help("Write every key as a keys document to FILE (`-`: stdout)")),
        ))
        .subcommand(
            clap::Command::new("verify")
                .about("Verify an evidence bundle: exit 0 when it verifies, 9 when it does not")
                .arg(Arg::new("file").value_name("FILE").required(true).help("The bundle (as `brutor evidence bundle` wrote it)"))
                .arg(Arg::new("offline").long("offline").action(ArgAction::SetTrue)
                    .help("Verify here, with no network, against the keys you pin (--keys, --key)"))
                .arg(Arg::new("keys").long("keys").value_name("FILE").action(ArgAction::Append).requires("offline")
                    .help("A keys document to trust (`brutor evidence keys -o`; repeatable)"))
                .arg(Arg::new("key").long("key").value_name("HEX").action(ArgAction::Append).requires("offline")
                    .help("A key to trust, in hex (repeatable)"))
                .arg(Arg::new("expected-digest").long("expected-digest").value_name("HEX")
                    .help("The digest the producer sealed, from a channel you trust"))
                .arg(Arg::new("witness-key").long("witness-key").value_name("HEX").action(ArgAction::Append).requires("offline")
                    .help("A witness key whose receipts to check (repeatable)"))
                .arg(Arg::new("tsa-pin").long("tsa-pin").value_name("PEM-FILE|HEX").action(ArgAction::Append).requires("offline")
                    .help("A timestamp authority certificate to trust: a PEM file or the SHA-256 of its DER (repeatable)")),
        )
}

fn run(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    match m.subcommand() {
        Some(("records", m)) => records(m, ctx),
        Some(("show", m)) => show(m, ctx),
        Some(("proof", m)) => proof(m, ctx),
        Some(("bundle", m)) => bundle(m, ctx),
        Some(("keys", m)) => keys(m, ctx),
        Some(("verify", m)) => verify_cmd(m, ctx),
        _ => Err(CliError::usage("brutor evidence: name a command (`--help`)").into()),
    }
}

fn strings(m: &ArgMatches, name: &str) -> Vec<String> {
    m.get_many::<String>(name)
        .map(|v| v.cloned().collect())
        .unwrap_or_default()
}

// ------------------------------------------------------------------ records

/// A sealed action record in a list, as the server sent it.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct EvidenceRecordItem {
    /// The record's members, as the server sent them.
    #[serde(flatten)]
    pub members: Map<String, Value>,
}

impl ListItem for EvidenceRecordItem {
    const LIST_KIND: &'static str = "EvidenceRecordList";
    const COLUMNS: &'static [(&'static str, &'static str)] = &[
        ("RECORD", "record_id"),
        ("TIME", "timestamp"),
        ("SYSTEM", "ai_system_id"),
        ("SURFACE", "surface"),
        ("KIND", "kind"),
        ("VERDICT", "verdict"),
        ("SEQ", "seq"),
    ];
}

/// A sealed action record with its body and Signed Statement, as the server
/// keeps them: the body is what the record's id is the digest of. Nested
/// under `sealed_record`, never flattened: the record's own `kind` (`decide`
/// or `fyi`) would meet this document's.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct EvidenceRecord {
    /// The server's answer, member for member.
    pub sealed_record: Map<String, Value>,
}

impl crate::output::kinds::Kind for EvidenceRecord {
    const KIND: &'static str = "EvidenceRecord";
    fn table(doc: &Value, t: &mut crate::output::table::Table) {
        let r = &doc["sealed_record"];
        t.field("record", cell(&r["record_id"]));
        t.field("time", cell(&r["timestamp"]));
        t.field("system", cell(&r["ai_system_id"]));
        t.field("run", cell(&r["root_task_id"]));
        t.field("surface", cell(&r["surface"]));
        t.field("kind", cell(&r["kind"]));
        t.field("verdict", cell(&r["verdict"]));
        t.field("kid", cell(&r["kid"]));
        t.field(
            "log",
            format!(
                "{} leaf {} (tree size now {})",
                cell(&r["log"]["log_id"]),
                cell(&r["log"]["seq"]),
                cell(&r["log"]["tree_size_now"])
            ),
        );
    }
}

server_document!(
    /// A record's RFC 6962 inclusion proof, as the server sent it.
    EvidenceRecordProof,
    "EvidenceRecordProof",
    |doc, t| {
        t.field("record", cell(&doc["record_id"]));
        t.field("log", cell(&doc["log_id"]));
        t.field(
            "leaf",
            format!(
                "{} of tree size {}",
                cell(&doc["leaf_index"]),
                cell(&doc["tree_size"])
            ),
        );
        t.field("leaf hash", cell(&doc["leaf_hash"]));
        t.field("root", cell(&doc["root"]));
        for (i, h) in doc["path"].as_array().into_iter().flatten().enumerate() {
            t.line(format!("  path[{i}] {}", cell(h)));
        }
    }
);

fn record_id(m: &ArgMatches) -> Result<&str, CliError> {
    m.get_one::<String>("record_id")
        .map(String::as_str)
        .ok_or_else(|| CliError::usage("missing <RECORD>"))
}

fn records(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let tenant_id = tenant(ctx)?;
    let client = ctx.session.admin()?;
    let opt = |name: &str| m.get_one::<String>(name).cloned();
    let (system, run, verdict, kind, surface, since, until) = (
        opt("system"),
        opt("run"),
        opt("verdict"),
        opt("kind"),
        opt("surface"),
        opt("since"),
        opt("until"),
    );
    let list: List<EvidenceRecordItem> = paging::collect(
        m,
        |offset, limit| {
            let query = types::GetEvidenceRecordsQuery {
                ai_system_id: system.clone(),
                kind: kind.clone(),
                limit: Some(limit),
                offset: Some(offset),
                root_task_id: run.clone(),
                since: since.clone(),
                surface: surface.clone(),
                tenant_id: tenant_id.clone(),
                until: until.clone(),
                verdict: verdict.clone(),
            };
            let page = ctx.session.run(client.get_evidence_records(&query))?;
            Ok(Page {
                items: page
                    .items
                    .iter()
                    .map(|r| {
                        Ok(EvidenceRecordItem {
                            members: files::members(to_value(r)?, "record")?,
                        })
                    })
                    .collect::<Result<_, CliError>>()?,
                offset: page.offset,
                total: page.total,
            })
        },
        &brutor_api::control_plane::operations::GET_EVIDENCE_RECORDS,
    )?;
    ctx.emit(&list)
}

fn show(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let query = types::GetEvidenceRecordsRecordIdQuery {
        tenant_id: tenant(ctx)?,
    };
    // The body is what the record's id is the digest of, and the statement
    // is signed: passed through as the server wrote them.
    let op = &brutor_api::control_plane::operations::GET_EVIDENCE_RECORDS_RECORD_ID;
    let path = format!(
        "/v1/admin/evidence/records/{}",
        paging::segment(op, "record_id", record_id(m)?)?
    );
    let doc = paging::document(ctx, op, path, &query, None::<&()>)?;
    ctx.emit(&EvidenceRecord {
        sealed_record: files::members(doc, "record")?,
    })
}

fn proof(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let query = types::GetEvidenceRecordsRecordIdProofQuery {
        tenant_id: tenant(ctx)?,
        tree_size: m
            .get_one::<u64>("tree-size")
            .map(|n| i64::try_from(*n).map_err(|_| CliError::usage("--tree-size is too large")))
            .transpose()?,
    };
    // Hashes: passed through as the server wrote them.
    let op = &brutor_api::control_plane::operations::GET_EVIDENCE_RECORDS_RECORD_ID_PROOF;
    let path = format!(
        "/v1/admin/evidence/records/{}/proof",
        paging::segment(op, "record_id", record_id(m)?)?
    );
    let doc = paging::document(ctx, op, path, &query, None::<&()>)?;
    ctx.emit(&EvidenceRecordProof {
        members: files::members(doc, "inclusion proof")?,
    })
}

// ------------------------------------------------------------------ bundle

fn bundle(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let selector = types::BundleSelector {
        ai_system_id: m.get_one::<String>("system").cloned(),
        from: m.get_one::<String>("from").cloned(),
        to: m.get_one::<String>("to").cloned(),
        root_task_id: m.get_one::<String>("run").cloned(),
        record_ids: m.contains_id("record").then(|| strings(m, "record")),
    };
    let body = types::BundleBuildRequest {
        selector,
        audience: m.get_one::<String>("audience").cloned(),
        framework_id: m.get_one::<String>("framework").cloned(),
        closure_depth: m.get_one::<u8>("closure-depth").map(|d| i64::from(*d)),
    };
    let query = types::PostEvidenceBundlesQuery {
        tenant_id: tenant(ctx)?,
    };
    // The bundle is a hashed, signed document: written as the core built it,
    // never through a typed model that could drop a member.
    let op = &brutor_api::control_plane::operations::POST_EVIDENCE_BUNDLES;
    let built = paging::document(ctx, op, op.path.to_owned(), &query, Some(&body))?;
    if built
        .get("bundle")
        .and_then(|b| b.get("manifest"))
        .is_none()
    {
        return Err(CliError::new(
            crate::error::CliCode::InvalidResponse,
            "the server's answer holds no evidence bundle",
        )
        .into());
    }
    let mut facts = Map::new();
    for k in ["bundle_id", "bundle_digest", "record_id", "disclosure_id"] {
        if let Some(v) = built.get(k).filter(|v| !v.is_null()) {
            facts.insert(k.into(), v.clone());
        }
    }
    files::export(
        ctx,
        m.get_one::<String>("output-file")
            .map_or("-", String::as_str),
        BUNDLE_CONTENT,
        &built,
        facts,
    )
}

// ------------------------------------------------------------------ keys

/// An evidence signing key, as the server sent it.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct EvidenceKey {
    /// The key's members, as the server sent them (`kid` is the public key in hex).
    #[serde(flatten)]
    pub members: Map<String, Value>,
}

impl ListItem for EvidenceKey {
    const LIST_KIND: &'static str = "EvidenceKeyList";
    const COLUMNS: &'static [(&'static str, &'static str)] = &[
        ("KID", "kid"),
        ("SCOPE", "scope"),
        ("STATUS", "status"),
        ("SOURCE", "source"),
        ("VALID UNTIL", "valid_until"),
    ];
}

/// The keys document an auditor pins: every key with its status, scope and,
/// once retired, `valid_until` (the instant from which it signs nothing: the
/// offline verifier refuses what it signed dated at or after it), and the
/// key the tenant's log signs under now. Public material only: the kid is
/// the public key.
pub fn keys_document(items: &[EvidenceKey], log_kid: Option<&str>) -> Value {
    let mut keys: Vec<Value> = items
        .iter()
        .map(|k| {
            let mut key = json!({
                "kid": k.members.get("kid").cloned().unwrap_or(Value::Null),
                "status": k.members.get("status").cloned().unwrap_or(Value::Null),
                "scope": k.members.get("scope").cloned().unwrap_or(Value::Null),
            });
            if let Some(until) = k.members.get("valid_until").filter(|v| !v.is_null()) {
                key["valid_until"] = until.clone();
            }
            key
        })
        .collect();
    if let Some(kid) = log_kid
        && !keys.iter().any(|k| k["kid"] == kid)
    {
        keys.push(json!({"kid": kid, "status": "active", "scope": "deployment"}));
    }
    json!({ "keys": keys })
}

fn keys(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let tenant_id = tenant(ctx)?;
    let client = ctx.session.admin()?;
    let export = m.get_one::<String>("output-file").cloned();
    let mut log_kid = None;
    let op = &brutor_api::control_plane::operations::GET_EVIDENCE_KEYS;
    let fetch = |offset, limit| {
        let query = types::GetEvidenceKeysQuery {
            limit: Some(limit),
            offset: Some(offset),
            tenant_id: tenant_id.clone(),
        };
        let page = ctx.session.run(client.get_evidence_keys(&query))?;
        log_kid = page.log_kid.clone();
        Ok(Page {
            items: page
                .items
                .iter()
                .map(|k| {
                    Ok(EvidenceKey {
                        members: files::members(to_value(k)?, "key")?,
                    })
                })
                .collect::<Result<_, CliError>>()?,
            offset: page.offset,
            total: page.total,
        })
    };
    if let Some(target) = export {
        // A pin file holds every key: the flags of a page do not apply.
        let list = paging::collect_all(fetch, op)?;
        let doc = keys_document(&list.items, log_kid.as_deref());
        let mut facts = Map::new();
        facts.insert(
            "keys".into(),
            json!(doc["keys"].as_array().map_or(0, Vec::len)),
        );
        return files::export(ctx, &target, KEYS_CONTENT, &doc, facts);
    }
    let list = paging::collect(m, fetch, op)?;
    ctx.emit(&list)
}

// ------------------------------------------------------------------ verify

fn verify_cmd(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let file = m
        .get_one::<String>("file")
        .ok_or_else(|| CliError::usage("missing <FILE>"))?;
    let value = read_json(file)?;
    let expected = m.get_one::<String>("expected-digest").cloned();
    let result = if m.get_flag("offline") {
        let mut pins = Pins {
            keys: strings(m, "key"),
            expected_digest: expected,
            witness_keys: strings(m, "witness-key"),
            ..Pins::default()
        };
        for path in strings(m, "keys") {
            let doc = read_json(&path)?;
            pins.key_files.push((path, doc));
        }
        for pin in strings(m, "tsa-pin") {
            pins.tsa_pins.push(tsa_pin(&pin)?);
        }
        verify::offline(file, &value, &pins)?
    } else {
        server_verify(ctx, file, &value, expected)?
    };
    let ok = result.ok;
    ctx.emit(&result)?;
    if ok {
        Ok(())
    } else {
        ctx.note(&format!("{file} does not verify: see the findings"));
        Err(CommandError::verdict(Exit::GateFailed))
    }
}

/// A TSA pin: the SHA-256 hex of a certificate's DER, or a PEM file's text.
fn tsa_pin(pin: &str) -> Result<String, CliError> {
    let hexlike = pin.len() == 64 && pin.chars().all(|c| c.is_ascii_hexdigit());
    if hexlike {
        return Ok(pin.to_ascii_lowercase());
    }
    std::fs::read_to_string(pin).map_err(|e| {
        CliError::new(
            crate::error::CliCode::InvalidFile,
            format!("--tsa-pin {pin}: not a SHA-256 in hex, and not a readable PEM file: {e}"),
        )
    })
}

fn server_verify(
    ctx: &mut Context<'_>,
    file: &str,
    value: &Value,
    expected: Option<String>,
) -> Result<EvidenceVerification, CliError> {
    let (bundle, wrapped) = brutor_verify::unwrap_bundle(value);
    let Value::Object(bundle) = bundle.clone() else {
        return Err(CliError::new(
            crate::error::CliCode::InvalidFile,
            format!("{file} is not an evidence bundle"),
        ));
    };
    let body = types::BundleVerifyRequest {
        bundle,
        bundle_digest: expected.or(wrapped),
    };
    let client = ctx.session.admin()?;
    let r = ctx
        .session
        .run(client.post_evidence_bundles_verify(&body))?;
    let mut facts = Map::new();
    for (k, v) in [
        ("records_verified", r.records_verified),
        ("proofs_verified", r.proofs_verified),
        ("heads_verified", r.heads_verified),
    ] {
        if let Some(v) = v {
            facts.insert(k.into(), json!(v));
        }
    }
    if !r.missing.is_empty() {
        facts.insert("missing".into(), json!(r.missing));
    }
    Ok(EvidenceVerification {
        mode: "server".into(),
        file: file.to_owned(),
        ok: r.ok,
        bundle_digest: r.bundle_digest.clone(),
        digest_matches: r.digest_matches,
        pinned_keys: 0,
        checks: Vec::new(),
        findings: r
            .findings
            .iter()
            .map(|f| {
                Ok(VerifyFinding {
                    code: f.code.clone(),
                    severity: to_value(&f.severity)?
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                    detail: f.detail.clone(),
                    record_id: f.record_id.clone(),
                })
            })
            .collect::<Result<_, CliError>>()?,
        facts,
    })
}
