// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The audit row chain's attestations: signatures under the audit key,
//! sealed prune records, and how a missing run of sequence numbers is
//! classified.
//!
//! These checks are pure, and they live here so that the gateway's chain
//! verifier, the offline CLI and the wasm verifier page classify a chain in
//! the same way. The gateway's `audit_verify` calls [`classify_gap`] and
//! [`verify_prune`]. The page calls [`verify_audit_chain`].
//!
//! # Keys
//!
//! An audit key is Ed25519 (a local seed, or a backend key: Vault Transit,
//! PKCS#11, Cloud KMS) or ECDSA P-256 (AWS KMS, Azure Key Vault, and any
//! backend that holds a P-256 key). A public key is written in one normal
//! form ([`normalize_public_key`]):
//!
//! * Ed25519: the raw 32-byte key, 64 hexadecimal characters;
//! * P-256: the DER `SubjectPublicKeyInfo` of the uncompressed point,
//!   182 hexadecimal characters.
//!
//! An Ed25519 `SubjectPublicKeyInfo` is accepted on input and normalised to
//! the raw form, so one key has exactly one spelling in a trust set.
//! Signatures are 64 bytes in both cases: RFC 8032 for Ed25519, and the
//! fixed-width `r || s` of ECDSA over SHA-256 of the message for P-256.
//!
//! # Prune records
//!
//! Every deletion of chained rows is declared by a prune record. It is
//! written before the rows go, and the gateway seals it with the audit key.
//! The seal covers the record's identity, its chain, its tenant, every
//! removed run with the hash of the run's last row, the count, the reason,
//! the actor and the time. A record whose seal does not verify under a
//! trusted key declares nothing. A record whose signature fails, whose key
//! is not trusted or whose fields contradict themselves is *forged*, and
//! the chain's verdict is `forged`. A record without a seal leaves its gap
//! undeclared.

use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdKey};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::report::{Outcome, Report, Severity};

/// The domain tag at the front of the bytes a prune seal signs. Nothing
/// else the audit key signs begins with it, so a prune seal can never be
/// replayed as a checkpoint or manifest signature, or the reverse.
pub const PRUNE_TAG: &str = "brutor-audit-prune-v1";

/// The tag checkpoints are signed under today, and the one accepted for
/// the oldest (the gateway's signed-shape versions).
pub const CHECKPOINT_TAGS: [&str; 2] = ["v2", "v1"];

/// Why rows were removed.
pub const REASON_RETENTION: &str = "retention";
/// A data subject's erasure.
pub const REASON_ERASURE: &str = "erasure";
/// The one-off prune an administrator asked for.
pub const REASON_MANUAL: &str = "manual";
/// The actor the audit writer declares its unwritten rows as: rows the
/// database refused (kept on a dead list) or lost. Its reason is the loss
/// reason (`write_failed`, `shed_at_capacity`, ...). Its gap is missing
/// evidence (`gap`), never a prune.
pub const WRITER_ACTOR: &str = "background_writer";

/// The reasons a policy deletion declares: its gap reads as `pruned`.
pub const POLICY_REASONS: [&str; 3] = [REASON_RETENTION, REASON_ERASURE, REASON_MANUAL];

/// Finding codes of the audit-chain verifier.
pub mod codes {
    /// The rows' hashes do not link (a row's `prev_hash` is not the
    /// previous row's `row_hash`).
    pub const CHAIN_BROKEN: &str = "audit_chain_broken";
    /// Sequence numbers are missing and no accepted prune record declares
    /// them.
    pub const GAP_UNDECLARED: &str = "audit_gap_undeclared";
    /// Sequence numbers the writer declared it could not write.
    pub const GAP_UNWRITTEN: &str = "audit_gap_unwritten";
    /// Sequence numbers a sealed prune record declares (info).
    pub const GAP_PRUNED: &str = "audit_gap_pruned";
    /// A prune record whose seal fails, whose key is not trusted, or whose
    /// fields contradict themselves.
    pub const PRUNE_FORGED: &str = "audit_prune_forged";
    /// A prune record without a seal: it declares nothing.
    pub const PRUNE_UNSEALED: &str = "audit_prune_unsealed";
    /// A checkpoint whose signature fails, or whose key is not trusted.
    pub const CHECKPOINT_FORGED: &str = "audit_checkpoint_forged";
    /// A checkpoint's head hash is not the row hash at its last sequence.
    pub const CHECKPOINT_MISMATCH: &str = "audit_checkpoint_mismatch";
    /// No checkpoint covers the rows: they link, and nothing signed them.
    pub const UNATTESTED: &str = "audit_chain_unattested";
}

// ---------------------------------------------------------------------------
// Keys and signatures
// ---------------------------------------------------------------------------

/// The algorithm of an audit key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyAlgorithm {
    Ed25519,
    EcdsaP256Sha256,
}

impl KeyAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::EcdsaP256Sha256 => "ecdsa_p256_sha256",
        }
    }
}

const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// A public key in its normal form (lower-case hex, see the module
/// documentation) and its algorithm. `None` for anything that is not a
/// valid Ed25519 or P-256 public key.
pub fn normalize_public_key(hex_key: &str) -> Option<(String, KeyAlgorithm)> {
    let bytes = hex::decode(hex_key.trim()).ok()?;
    let raw_ed = |raw: &[u8]| -> Option<(String, KeyAlgorithm)> {
        let arr: [u8; 32] = raw.try_into().ok()?;
        EdKey::from_bytes(&arr).ok()?;
        Some((hex::encode(arr), KeyAlgorithm::Ed25519))
    };
    match bytes.len() {
        32 => raw_ed(&bytes),
        44 if bytes.starts_with(&ED25519_SPKI_PREFIX) => raw_ed(&bytes[12..]),
        91 if bytes.starts_with(&P256_SPKI_PREFIX) => {
            p256::ecdsa::VerifyingKey::from_sec1_bytes(&bytes[26..]).ok()?;
            Some((hex::encode(&bytes), KeyAlgorithm::EcdsaP256Sha256))
        }
        _ => None,
    }
}

/// The normal form of a public key given as raw bytes from a signer: the
/// DER SPKI a key backend returns, or a raw Ed25519 key.
pub fn normalize_public_key_bytes(bytes: &[u8]) -> Option<(String, KeyAlgorithm)> {
    normalize_public_key(&hex::encode(bytes))
}

/// Whether `signature_hex` is a valid signature of `message` under
/// `public_key_hex` (any spelling [`normalize_public_key`] accepts).
/// Ed25519 is checked strictly (RFC 8032 with the small-order and
/// malleability checks).
pub fn verify_signature(public_key_hex: &str, message: &[u8], signature_hex: &str) -> bool {
    let Some((key, alg)) = normalize_public_key(public_key_hex) else {
        return false;
    };
    let Ok(sig) = hex::decode(signature_hex.trim()) else {
        return false;
    };
    let Ok(sig): Result<[u8; 64], _> = sig.try_into() else {
        return false;
    };
    let Ok(key) = hex::decode(key) else {
        return false;
    };
    match alg {
        KeyAlgorithm::Ed25519 => {
            let Ok(arr): Result<[u8; 32], _> = key.as_slice().try_into() else {
                return false;
            };
            let Ok(vk) = EdKey::from_bytes(&arr) else {
                return false;
            };
            vk.verify_strict(message, &EdSignature::from_bytes(&sig))
                .is_ok()
        }
        KeyAlgorithm::EcdsaP256Sha256 => {
            let Ok(vk) = p256::ecdsa::VerifyingKey::from_sec1_bytes(&key[26..]) else {
                return false;
            };
            let Ok(s) = p256::ecdsa::Signature::from_slice(&sig) else {
                return false;
            };
            vk.verify_prehash(&Sha256::digest(message), &s).is_ok()
        }
    }
}

/// What a signature under the audit key is worth.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SealStatus {
    /// It verifies, under a key the relying party trusts.
    Trusted,
    /// It verifies, under a key the relying party never trusted.
    UntrustedKey,
    /// It does not verify, or the key or signature is malformed.
    BadSignature,
    /// The record contradicts itself (see [`check_prune_record`]): a
    /// signature over it proves nothing.
    Malformed,
    /// There is no signature.
    Unsealed,
}

impl SealStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Trusted => "trusted",
            Self::UntrustedKey => "untrusted_key",
            Self::BadSignature => "bad_signature",
            Self::Malformed => "malformed",
            Self::Unsealed => "unsealed",
        }
    }

    /// Someone produced a seal, or a record, that does not hold.
    pub fn is_forged(self) -> bool {
        matches!(
            self,
            Self::UntrustedKey | Self::BadSignature | Self::Malformed
        )
    }
}

/// Classify a signature: valid under a key `trusted` admits, valid under
/// another key, or not valid. `trusted` receives the normalised key.
pub fn seal_status(
    public_key_hex: &str,
    message: &[u8],
    signature_hex: &str,
    trusted: &dyn Fn(&str) -> bool,
) -> SealStatus {
    if !verify_signature(public_key_hex, message, signature_hex) {
        return SealStatus::BadSignature;
    }
    match normalize_public_key(public_key_hex) {
        Some((key, _)) if trusted(&key) => SealStatus::Trusted,
        Some(_) => SealStatus::UntrustedKey,
        None => SealStatus::BadSignature,
    }
}

// ---------------------------------------------------------------------------
// Prune records
// ---------------------------------------------------------------------------

/// One contiguous run of removed sequence numbers, with the `row_hash` of
/// its last row: the first surviving row after the run must carry it as its
/// `prev_hash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrunedRun {
    pub from: i64,
    pub to: i64,
    pub tail_hash: String,
}

/// A prune record: what was removed from one chain, by whom and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneRecord {
    pub id: String,
    pub chain_id: String,
    /// The tenant whose rows were removed; `None` for a system-wide prune.
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub seq_min: i64,
    pub seq_max: i64,
    pub row_count: i64,
    pub runs: Vec<PrunedRun>,
    pub reason: String,
    pub actor: String,
    /// When the gateway sealed it: RFC 3339 UTC with microseconds
    /// (`2026-11-23T19:10:00.123456Z`).
    pub pruned_at: String,
}

/// The seal over a prune record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneSeal {
    /// 64 bytes, hex.
    pub signature: String,
    /// The audit key's public half, in any spelling
    /// [`normalize_public_key`] accepts.
    pub public_key: String,
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_utc_micros(s: &str) -> bool {
    // YYYY-MM-DDTHH:MM:SS.ffffffZ
    let b = s.as_bytes();
    b.len() == 27
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            10 => *c == b'T',
            13 | 16 => *c == b':',
            19 => *c == b'.',
            26 => *c == b'Z',
            _ => c.is_ascii_digit(),
        })
}

/// The ways a prune record can contradict itself. Empty when it is
/// well formed: runs ascending, disjoint and non-empty; `seq_min` and
/// `seq_max` the first and last removed sequence; `row_count` the number
/// removed; each tail hash 64 lower-case hex; a policy reason for a policy
/// actor, a loss reason for the writer ([`WRITER_ACTOR`]); an actor; a
/// UTC time with microseconds; no field containing a NUL (the signed bytes
/// are NUL-separated).
pub fn check_prune_record(r: &PruneRecord) -> Vec<&'static str> {
    let mut defects = Vec::new();
    if r.runs.is_empty() {
        defects.push("no runs");
    }
    let mut count: i64 = 0;
    let mut last: Option<i64> = None;
    for run in &r.runs {
        if run.from < 0 || run.to < run.from {
            defects.push("a run ends before it starts");
        }
        if last.is_some_and(|l| run.from <= l) {
            defects.push("runs overlap or are out of order");
        }
        if !is_hex64(&run.tail_hash) {
            defects.push("a tail hash is not 64 lower-case hexadecimal characters");
        }
        count = count.saturating_add(run.to.saturating_sub(run.from).saturating_add(1));
        last = Some(run.to);
    }
    if let (Some(first), Some(end)) = (r.runs.first(), r.runs.last())
        && (r.seq_min != first.from || r.seq_max != end.to)
    {
        defects.push("seq_min and seq_max are not the first and last removed sequence");
    }
    if count != r.row_count {
        defects.push("row_count is not the number of removed sequences");
    }
    let writer_reason = !r.reason.is_empty()
        && r.reason
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b == b'_');
    let known = if r.actor == WRITER_ACTOR {
        writer_reason && !POLICY_REASONS.contains(&r.reason.as_str())
    } else {
        POLICY_REASONS.contains(&r.reason.as_str())
    };
    if !known {
        defects.push("unknown reason for its actor");
    }
    if r.actor.trim().is_empty() {
        defects.push("no actor");
    }
    if !is_utc_micros(&r.pruned_at) {
        defects.push("pruned_at is not a UTC time with microseconds");
    }
    let texts = [
        r.id.as_str(),
        r.chain_id.as_str(),
        r.tenant_id.as_deref().unwrap_or(""),
        r.reason.as_str(),
        r.actor.as_str(),
    ];
    if texts.iter().any(|t| t.contains('\0')) || r.id.is_empty() || r.chain_id.is_empty() {
        defects.push("an identifying field is empty or contains NUL");
    }
    defects
}

/// The bytes a prune seal signs: NUL-terminated fields, starting with
/// [`PRUNE_TAG`]. An absent tenant and an empty one are told apart by a
/// presence flag.
pub fn canonical_prune_bytes(r: &PruneRecord) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + 96 * r.runs.len());
    let mut push = |s: &str| {
        out.extend_from_slice(s.as_bytes());
        out.push(0);
    };
    push(PRUNE_TAG);
    push(&r.id);
    push(&r.chain_id);
    push(if r.tenant_id.is_some() { "1" } else { "0" });
    push(r.tenant_id.as_deref().unwrap_or(""));
    push(&r.seq_min.to_string());
    push(&r.seq_max.to_string());
    push(&r.row_count.to_string());
    push(&r.reason);
    push(&r.actor);
    push(&r.pruned_at);
    push(&r.runs.len().to_string());
    for run in &r.runs {
        push(&run.from.to_string());
        push(&run.to.to_string());
        push(&run.tail_hash);
    }
    out
}

/// What a prune record's seal is worth. A record that contradicts itself is
/// [`SealStatus::Malformed`] whatever its signature says.
pub fn verify_prune(
    r: &PruneRecord,
    seal: Option<&PruneSeal>,
    trusted: &dyn Fn(&str) -> bool,
) -> SealStatus {
    let Some(seal) = seal else {
        return SealStatus::Unsealed;
    };
    if !check_prune_record(r).is_empty() {
        return SealStatus::Malformed;
    }
    seal_status(
        &seal.public_key,
        &canonical_prune_bytes(r),
        &seal.signature,
        trusted,
    )
}

// ---------------------------------------------------------------------------
// Gaps
// ---------------------------------------------------------------------------

/// Who declared a removed run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Declarer {
    /// A retention sweep, an erasure or a one-off prune.
    Policy,
    /// The audit writer, for rows it could not write.
    Writer,
}

/// A removed run from an accepted (sealed, trusted) prune record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredRun {
    pub from: i64,
    pub to: i64,
    pub tail_hash: String,
    pub by: Declarer,
}

/// The runs an accepted prune record declares.
pub fn declared_runs(r: &PruneRecord) -> Vec<DeclaredRun> {
    let by = if r.actor == WRITER_ACTOR {
        Declarer::Writer
    } else {
        Declarer::Policy
    };
    r.runs
        .iter()
        .map(|run| DeclaredRun {
            from: run.from,
            to: run.to,
            tail_hash: run.tail_hash.clone(),
            by,
        })
        .collect()
}

/// A missing run of sequence numbers: every sequence strictly between
/// `after` and `before`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainGap {
    pub after: i64,
    pub before: i64,
    /// The `prev_hash` of the first row after the gap. `None` at the end of
    /// a chain, where no survivor follows.
    pub survivor_prev: Option<String>,
    /// The gap runs to the chain's known end: there is no survivor to link.
    pub trailing: bool,
}

/// How a gap is accounted for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GapClass {
    /// Declared by a policy, and the survivor links to the declared tail.
    Pruned,
    /// Declared by the writer as never written.
    Unwritten,
    /// Nobody declared it, or the survivor does not link.
    Undeclared,
}

/// Whether `runs` together cover every sequence of the gap. Returns the
/// tail hash of the run that covers `before - 1` (what the survivor must
/// link to), or `None` when a sequence is not covered. Computed as interval
/// coverage: a gap of millions of rows costs a sort, not millions of scans.
fn declared_span<'a>(
    runs: impl Iterator<Item = &'a DeclaredRun>,
    after: i64,
    before: i64,
) -> Option<String> {
    if before <= after + 1 {
        return None;
    }
    let (first, last) = (after + 1, before - 1);
    let mut spans: Vec<(i64, i64, &str)> =
        runs.map(|r| (r.from, r.to, r.tail_hash.as_str())).collect();
    spans.sort_unstable_by_key(|(from, _, _)| *from);
    let mut cursor = first;
    let mut tail: Option<String> = None;
    for (from, to, hash) in spans {
        if from > cursor {
            break;
        }
        if to >= cursor {
            if (from..=to).contains(&last) {
                tail = Some(hash.to_string());
            }
            cursor = to + 1;
        }
        if cursor > last {
            break;
        }
    }
    if cursor > last { tail } else { None }
}

/// Classify one gap against the runs of the accepted prune records.
///
/// `Pruned` needs the policy declarations alone to cover the gap. A gap
/// that needs a writer declaration is `Unwritten`. In both cases the
/// survivor must link to the declared tail, unless the gap is trailing.
pub fn classify_gap(gap: &ChainGap, runs: &[DeclaredRun]) -> GapClass {
    let links = |tail: &str| gap.trailing || gap.survivor_prev.as_deref() == Some(tail);
    let policy = runs.iter().filter(|r| r.by == Declarer::Policy);
    if declared_span(policy, gap.after, gap.before).is_some_and(|t| links(&t)) {
        return GapClass::Pruned;
    }
    if declared_span(runs.iter(), gap.after, gap.before).is_some_and(|t| links(&t)) {
        return GapClass::Unwritten;
    }
    GapClass::Undeclared
}

// ---------------------------------------------------------------------------
// Checkpoints
// ---------------------------------------------------------------------------

/// The bytes a checkpoint signature covers under `tag`.
pub fn canonical_checkpoint_bytes(
    tag: &str,
    chain_id: &str,
    seq_start: i64,
    seq_end: i64,
    head_hash: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(160);
    for field in [
        tag,
        chain_id,
        &seq_start.to_string(),
        &seq_end.to_string(),
        head_hash,
    ] {
        out.extend_from_slice(field.as_bytes());
        out.push(0);
    }
    out
}

/// What a checkpoint's signature is worth, under either signed-shape tag.
pub fn checkpoint_status(
    chain_id: &str,
    seq_start: i64,
    seq_end: i64,
    head_hash: &str,
    signature_hex: &str,
    public_key_hex: &str,
    trusted: &dyn Fn(&str) -> bool,
) -> SealStatus {
    let signed = CHECKPOINT_TAGS.iter().any(|tag| {
        verify_signature(
            public_key_hex,
            &canonical_checkpoint_bytes(tag, chain_id, seq_start, seq_end, head_hash),
            signature_hex,
        )
    });
    if !signed {
        return SealStatus::BadSignature;
    }
    match normalize_public_key(public_key_hex) {
        Some((key, _)) if trusted(&key) => SealStatus::Trusted,
        Some(_) => SealStatus::UntrustedKey,
        None => SealStatus::BadSignature,
    }
}

// ---------------------------------------------------------------------------
// Offline verification of an exported chain
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct ExportRow {
    seq: i64,
    prev_hash: String,
    row_hash: String,
}

#[derive(Debug, Deserialize)]
struct ExportCheckpoint {
    seq_start: i64,
    seq_end: i64,
    head_hash: String,
    signature: String,
    public_key: String,
}

#[derive(Debug, Deserialize)]
struct ExportPrune {
    #[serde(flatten)]
    record: PruneRecord,
    #[serde(default)]
    signature: Option<String>,
    #[serde(default)]
    public_key: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ExportChain {
    chain_id: String,
    rows: Vec<ExportRow>,
    #[serde(default)]
    checkpoints: Vec<ExportCheckpoint>,
    #[serde(default)]
    prunes: Vec<ExportPrune>,
    /// The chain's known end (the furthest sequence a checkpoint or a
    /// declaration names). Missing rows after the last row up to it are a
    /// gap.
    #[serde(default)]
    extent: Option<i64>,
}

/// Verify an exported audit chain: `{chain_id, rows: [{seq, prev_hash,
/// row_hash}], checkpoints?: [...], prunes?: [prune record + signature,
/// public_key], extent?}`. `trusted_keys` are the audit public keys the
/// relying party trusts (hex, any spelling [`normalize_public_key`]
/// accepts). Without trusted keys no signature can be trusted, and the
/// report says so.
///
/// What it checks: the rows link (each row's `prev_hash` is the previous
/// row's `row_hash` where sequences are adjacent), each checkpoint's
/// signature and head, each prune record's seal, and how each gap is
/// accounted for. It does not recompute a row's hash from the row's
/// contents. That needs the row's covered columns, and the gateway's chain
/// verifier does it.
pub fn verify_audit_chain(chain: &Value, trusted_keys: &[String]) -> Report {
    let mut r = Report::new("audit_chain");
    let input: ExportChain = match serde_json::from_value(chain.clone()) {
        Ok(c) => c,
        Err(e) => {
            r.find(
                crate::codes::INPUT_INVALID,
                Severity::Error,
                format!("not an audit chain export: {e}"),
            );
            return r.finish();
        }
    };
    let trusted: std::collections::HashSet<String> = trusted_keys
        .iter()
        .filter_map(|k| normalize_public_key(k).map(|(k, _)| k))
        .collect();
    let is_trusted = |k: &str| trusted.contains(k);
    r.fact("chain_id", input.chain_id.clone());
    r.fact("rows", input.rows.len() as i64);
    if trusted.is_empty() {
        r.find(
            crate::codes::KID_NOT_PINNED,
            Severity::Warning,
            "no trusted audit key was supplied: no checkpoint or prune seal can be trusted",
        );
    }

    let mut rows: Vec<&ExportRow> = input.rows.iter().collect();
    rows.sort_by_key(|x| x.seq);

    // Linkage and gaps.
    let mut broken = 0usize;
    let mut gaps: Vec<ChainGap> = Vec::new();
    for pair in rows.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        if b.seq == a.seq + 1 {
            if b.prev_hash != a.row_hash {
                broken += 1;
                r.find(
                    codes::CHAIN_BROKEN,
                    Severity::Error,
                    format!("row {} does not link to row {}", b.seq, a.seq),
                );
            }
        } else if b.seq > a.seq + 1 {
            gaps.push(ChainGap {
                after: a.seq,
                before: b.seq,
                survivor_prev: Some(b.prev_hash.clone()),
                trailing: false,
            });
        } else {
            broken += 1;
            r.find(
                codes::CHAIN_BROKEN,
                Severity::Error,
                format!("sequence {} appears twice", b.seq),
            );
        }
    }
    if let (Some(last), Some(extent)) = (rows.last(), input.extent)
        && extent > last.seq
    {
        gaps.push(ChainGap {
            after: last.seq,
            before: extent + 1,
            survivor_prev: None,
            trailing: true,
        });
    }
    r.check(
        "linkage",
        if broken == 0 {
            Outcome::Ok
        } else {
            Outcome::Failed
        },
        format!("{} rows; {} links fail", rows.len(), broken),
    );

    // Prune records.
    let mut accepted: Vec<DeclaredRun> = Vec::new();
    let mut forged_prunes = 0i64;
    for p in &input.prunes {
        if p.record.chain_id != input.chain_id {
            continue;
        }
        let seal = match (&p.signature, &p.public_key) {
            (Some(signature), Some(public_key)) => Some(PruneSeal {
                signature: signature.clone(),
                public_key: public_key.clone(),
            }),
            _ => None,
        };
        let status = verify_prune(&p.record, seal.as_ref(), &is_trusted);
        match status {
            SealStatus::Trusted => accepted.extend(declared_runs(&p.record)),
            SealStatus::Unsealed => r.find(
                codes::PRUNE_UNSEALED,
                Severity::Warning,
                format!(
                    "prune record {} has no seal and declares nothing",
                    p.record.id
                ),
            ),
            s => {
                forged_prunes += 1;
                r.find(
                    codes::PRUNE_FORGED,
                    Severity::Error,
                    format!("prune record {}: {}", p.record.id, s.as_str()),
                );
            }
        }
    }
    r.check(
        "prune_seals",
        if forged_prunes == 0 {
            Outcome::Ok
        } else {
            Outcome::Failed
        },
        format!(
            "{} prune records; {} accepted runs; {} forged",
            input.prunes.len(),
            accepted.len(),
            forged_prunes
        ),
    );

    let (mut pruned_rows, mut unwritten_rows, mut undeclared) = (0i64, 0i64, 0usize);
    for g in &gaps {
        let missing = g.before - g.after - 1;
        match classify_gap(g, &accepted) {
            GapClass::Pruned => {
                pruned_rows += missing;
                r.find(
                    codes::GAP_PRUNED,
                    Severity::Info,
                    format!("{missing} rows after {} are a declared prune", g.after),
                );
            }
            GapClass::Unwritten => {
                unwritten_rows += missing;
                r.find(
                    codes::GAP_UNWRITTEN,
                    Severity::Error,
                    format!(
                        "{missing} rows after {} were never written (declared by the writer)",
                        g.after
                    ),
                );
            }
            GapClass::Undeclared => {
                undeclared += 1;
                r.find(
                    codes::GAP_UNDECLARED,
                    Severity::Error,
                    format!(
                        "{missing} rows after {} are missing and nobody declared them",
                        g.after
                    ),
                );
            }
        }
    }
    r.check(
        "gaps",
        if undeclared == 0 && unwritten_rows == 0 {
            Outcome::Ok
        } else {
            Outcome::Failed
        },
        format!(
            "{} gaps; {} rows pruned (declared); {} rows unwritten; {} undeclared gaps",
            gaps.len(),
            pruned_rows,
            unwritten_rows,
            undeclared
        ),
    );

    // Checkpoints.
    let by_seq: std::collections::HashMap<i64, &str> =
        rows.iter().map(|x| (x.seq, x.row_hash.as_str())).collect();
    let mut valid = 0usize;
    let mut bad = 0usize;
    for cp in &input.checkpoints {
        let status = checkpoint_status(
            &input.chain_id,
            cp.seq_start,
            cp.seq_end,
            &cp.head_hash,
            &cp.signature,
            &cp.public_key,
            &is_trusted,
        );
        if status.is_forged() {
            bad += 1;
            r.find(
                codes::CHECKPOINT_FORGED,
                Severity::Error,
                format!(
                    "checkpoint {}..{}: {}",
                    cp.seq_start,
                    cp.seq_end,
                    status.as_str()
                ),
            );
            continue;
        }
        match by_seq.get(&cp.seq_end) {
            Some(h) if *h != cp.head_hash => {
                bad += 1;
                r.find(
                    codes::CHECKPOINT_MISMATCH,
                    Severity::Error,
                    format!(
                        "checkpoint {}..{} names another head",
                        cp.seq_start, cp.seq_end
                    ),
                );
            }
            _ => valid += 1,
        }
    }
    r.check(
        "checkpoints",
        if bad == 0 {
            Outcome::Ok
        } else {
            Outcome::Failed
        },
        format!(
            "{} checkpoints; {valid} valid; {bad} fail",
            input.checkpoints.len()
        ),
    );
    if valid == 0 && !rows.is_empty() {
        r.find(
            codes::UNATTESTED,
            Severity::Warning,
            "no valid checkpoint: the rows link, and nothing signed them",
        );
    }
    r.fact("pruned_rows", pruned_rows);
    r.fact("unwritten_rows", unwritten_rows);
    r.fact("forged_prunes", forged_prunes);
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer as _;
    use p256::ecdsa::signature::hazmat::PrehashSigner;

    fn h(n: u8) -> String {
        hex::encode([n; 32])
    }

    fn ed() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[7u8; 32])
    }

    fn p256_key() -> p256::ecdsa::SigningKey {
        p256::ecdsa::SigningKey::from_slice(&[9u8; 32]).unwrap()
    }

    fn p256_spki_hex(k: &p256::ecdsa::SigningKey) -> String {
        let point = k.verifying_key().to_sec1_point(false);
        let mut out = P256_SPKI_PREFIX.to_vec();
        out.extend_from_slice(point.as_bytes());
        hex::encode(out)
    }

    fn p256_sign(k: &p256::ecdsa::SigningKey, msg: &[u8]) -> String {
        let sig: p256::ecdsa::Signature = k.sign_prehash(&Sha256::digest(msg)).unwrap();
        hex::encode(sig.to_bytes())
    }

    fn record() -> PruneRecord {
        PruneRecord {
            id: "prune-01".into(),
            chain_id: "chain-a".into(),
            tenant_id: Some("default".into()),
            seq_min: 3,
            seq_max: 7,
            row_count: 4,
            runs: vec![
                PrunedRun {
                    from: 3,
                    to: 4,
                    tail_hash: h(4),
                },
                PrunedRun {
                    from: 6,
                    to: 7,
                    tail_hash: h(7),
                },
            ],
            reason: REASON_MANUAL.into(),
            actor: "admin-42".into(),
            pruned_at: "2026-11-23T19:10:00.123456Z".into(),
        }
    }

    fn seal_ed(r: &PruneRecord) -> PruneSeal {
        let k = ed();
        PruneSeal {
            signature: hex::encode(k.sign(&canonical_prune_bytes(r)).to_bytes()),
            public_key: hex::encode(k.verifying_key().to_bytes()),
        }
    }

    #[test]
    fn keys_have_one_normal_form() {
        let k = ed();
        let raw = hex::encode(k.verifying_key().to_bytes());
        let mut spki = ED25519_SPKI_PREFIX.to_vec();
        spki.extend_from_slice(&k.verifying_key().to_bytes());
        assert_eq!(
            normalize_public_key(&raw).unwrap(),
            (raw.clone(), KeyAlgorithm::Ed25519)
        );
        assert_eq!(normalize_public_key(&hex::encode(&spki)).unwrap().0, raw);
        assert_eq!(normalize_public_key(&raw.to_uppercase()).unwrap().0, raw);
        let p = p256_spki_hex(&p256_key());
        assert_eq!(
            normalize_public_key(&p).unwrap(),
            (p.clone(), KeyAlgorithm::EcdsaP256Sha256)
        );
        assert!(normalize_public_key("00").is_none());
        assert!(normalize_public_key(&"zz".repeat(32)).is_none());
        // A P-256 SPKI whose point is not on the curve.
        let mut off = hex::decode(&p).unwrap();
        off[60] ^= 1;
        assert!(normalize_public_key(&hex::encode(off)).is_none());
    }

    #[test]
    fn both_algorithms_verify_and_reject_a_changed_message() {
        let k = ed();
        let sig = hex::encode(k.sign(b"m").to_bytes());
        let pk = hex::encode(k.verifying_key().to_bytes());
        assert!(verify_signature(&pk, b"m", &sig));
        assert!(!verify_signature(&pk, b"n", &sig));
        let p = p256_key();
        let ps = p256_sign(&p, b"m");
        assert!(verify_signature(&p256_spki_hex(&p), b"m", &ps));
        assert!(!verify_signature(&p256_spki_hex(&p), b"n", &ps));
        // An Ed25519 signature under a P-256 key, and the reverse.
        assert!(!verify_signature(&p256_spki_hex(&p), b"m", &sig));
        assert!(!verify_signature(&pk, b"m", &ps));
        assert!(!verify_signature(&pk, b"m", "00"));
    }

    #[test]
    fn a_sealed_prune_record_is_trusted_under_a_trusted_key_only() {
        let r = record();
        let seal = seal_ed(&r);
        let pk = seal.public_key.clone();
        assert_eq!(
            verify_prune(&r, Some(&seal), &|k| k == pk),
            SealStatus::Trusted
        );
        assert_eq!(
            verify_prune(&r, Some(&seal), &|_| false),
            SealStatus::UntrustedKey
        );
        assert_eq!(verify_prune(&r, None, &|_| true), SealStatus::Unsealed);
    }

    #[test]
    fn a_p256_seal_verifies_like_an_ed25519_one() {
        let r = record();
        let k = p256_key();
        let seal = PruneSeal {
            signature: p256_sign(&k, &canonical_prune_bytes(&r)),
            public_key: p256_spki_hex(&k),
        };
        let pk = seal.public_key.clone();
        assert_eq!(
            verify_prune(&r, Some(&seal), &|x| x == pk),
            SealStatus::Trusted
        );
    }

    #[test]
    fn every_sealed_field_is_covered() {
        let r = record();
        let seal = seal_ed(&r);
        let pk = seal.public_key.clone();
        let trusted = |k: &str| k == pk;
        type Edit = Box<dyn Fn(&mut PruneRecord)>;
        let edits: Vec<Edit> = vec![
            Box::new(|r| r.id.push('x')),
            Box::new(|r| r.chain_id.push('x')),
            Box::new(|r| r.tenant_id = None),
            Box::new(|r| r.tenant_id = Some("other".into())),
            Box::new(|r| r.reason = REASON_RETENTION.into()),
            Box::new(|r| r.actor = "retention-sweeper".into()),
            Box::new(|r| r.pruned_at = "2026-11-23T19:10:00.123457Z".into()),
            Box::new(|r| r.runs[1].tail_hash = h(9)),
            // Widening a declared run (and the counts with it, so the record
            // stays well formed): still not what was sealed.
            Box::new(|r| {
                r.runs[1].to = 8;
                r.seq_max = 8;
                r.row_count = 5;
            }),
        ];
        for (i, edit) in edits.iter().enumerate() {
            let mut forged = r.clone();
            edit(&mut forged);
            let status = verify_prune(&forged, Some(&seal), &trusted);
            assert!(status.is_forged(), "edit {i} still verifies: {status:?}");
        }
    }

    #[test]
    fn a_record_that_contradicts_itself_is_malformed_whatever_it_is_signed_with() {
        let mut r = record();
        r.row_count = 5;
        let seal = seal_ed(&r);
        assert_eq!(
            verify_prune(&r, Some(&seal), &|_| true),
            SealStatus::Malformed
        );
        let mut r = record();
        r.runs.swap(0, 1);
        assert!(!check_prune_record(&r).is_empty());
        let mut r = record();
        r.reason = "because".into();
        assert!(!check_prune_record(&r).is_empty());
        let mut r = record();
        r.actor = "a\0b".into();
        assert!(!check_prune_record(&r).is_empty());
        assert!(check_prune_record(&record()).is_empty());
    }

    #[test]
    fn a_prune_seal_is_not_a_checkpoint_signature() {
        let r = record();
        let seal = seal_ed(&r);
        let st = checkpoint_status(
            &r.chain_id,
            r.seq_min,
            r.seq_max,
            &h(7),
            &seal.signature,
            &seal.public_key,
            &|_| true,
        );
        assert_eq!(st, SealStatus::BadSignature);
    }

    #[test]
    fn gaps_are_classified_by_who_declared_them() {
        let policy = vec![DeclaredRun {
            from: 3,
            to: 4,
            tail_hash: h(4),
            by: Declarer::Policy,
        }];
        let gap = |survivor: &str| ChainGap {
            after: 2,
            before: 5,
            survivor_prev: Some(survivor.into()),
            trailing: false,
        };
        assert_eq!(classify_gap(&gap(&h(4)), &policy), GapClass::Pruned);
        // The survivor does not link to the declared tail.
        assert_eq!(classify_gap(&gap(&h(5)), &policy), GapClass::Undeclared);
        let writer = vec![DeclaredRun {
            by: Declarer::Writer,
            ..policy[0].clone()
        }];
        assert_eq!(classify_gap(&gap(&h(4)), &writer), GapClass::Unwritten);
        assert_eq!(classify_gap(&gap(&h(4)), &[]), GapClass::Undeclared);
        // Partly declared.
        let wider = ChainGap {
            after: 1,
            ..gap(&h(4))
        };
        assert_eq!(classify_gap(&wider, &policy), GapClass::Undeclared);
        // Trailing: no survivor to link.
        let trailing = ChainGap {
            survivor_prev: None,
            trailing: true,
            ..gap("")
        };
        assert_eq!(classify_gap(&trailing, &policy), GapClass::Pruned);
    }

    fn export(prunes: Value) -> Value {
        // Rows 0..=9 with 3,4 and 6,7 removed; hashes h(seq).
        let rows: Vec<Value> = (0..10u8)
            .filter(|s| ![3u8, 4, 6, 7].contains(s))
            .map(|s| {
                serde_json::json!({
                    "seq": s,
                    "prev_hash": if s == 0 { h(255) } else { h(s - 1) },
                    "row_hash": h(s),
                })
            })
            .collect();
        serde_json::json!({"chain_id": "chain-a", "rows": rows, "prunes": prunes})
    }

    fn with_seal(r: &PruneRecord, seal: &PruneSeal) -> Value {
        let mut v = serde_json::to_value(r).unwrap();
        v["signature"] = seal.signature.clone().into();
        v["public_key"] = seal.public_key.clone().into();
        v
    }

    #[test]
    fn an_exported_chain_with_a_declared_gap_verifies() {
        let r = record();
        let seal = seal_ed(&r);
        let report = verify_audit_chain(
            &export(serde_json::json!([with_seal(&r, &seal)])),
            std::slice::from_ref(&seal.public_key),
        );
        assert!(report.ok, "{:?}", report.findings);
        assert_eq!(report.facts["pruned_rows"], 4);
        assert!(report.codes().contains(&codes::GAP_PRUNED));
    }

    #[test]
    fn an_exported_chain_with_an_undeclared_gap_fails() {
        let seal = seal_ed(&record());
        let report = verify_audit_chain(&export(serde_json::json!([])), &[seal.public_key]);
        assert!(!report.ok);
        assert_eq!(
            report
                .codes()
                .iter()
                .filter(|c| **c == codes::GAP_UNDECLARED)
                .count(),
            2
        );
    }

    #[test]
    fn a_forged_prune_record_fails_and_declares_nothing() {
        let r = record();
        let seal = seal_ed(&r);
        let mut forged = r.clone();
        forged.reason = REASON_RETENTION.into();
        let report = verify_audit_chain(
            &export(serde_json::json!([with_seal(&forged, &seal)])),
            std::slice::from_ref(&seal.public_key),
        );
        assert!(!report.ok);
        assert!(report.codes().contains(&codes::PRUNE_FORGED));
        assert!(report.codes().contains(&codes::GAP_UNDECLARED));
        // A record sealed with a key nobody trusts.
        let other = ed25519_dalek::SigningKey::from_bytes(&[8u8; 32]);
        let rogue = PruneSeal {
            signature: hex::encode(other.sign(&canonical_prune_bytes(&r)).to_bytes()),
            public_key: hex::encode(other.verifying_key().to_bytes()),
        };
        let report = verify_audit_chain(
            &export(serde_json::json!([with_seal(&r, &rogue)])),
            std::slice::from_ref(&seal.public_key),
        );
        assert!(report.codes().contains(&codes::PRUNE_FORGED));
        // An unsealed one.
        let report = verify_audit_chain(
            &export(serde_json::json!([serde_json::to_value(&r).unwrap()])),
            &[seal.public_key],
        );
        assert!(report.codes().contains(&codes::PRUNE_UNSEALED));
        assert!(report.codes().contains(&codes::GAP_UNDECLARED));
    }

    #[test]
    fn checkpoints_are_checked_offline() {
        let k = ed();
        let pk = hex::encode(k.verifying_key().to_bytes());
        let sig = hex::encode(
            k.sign(&canonical_checkpoint_bytes("v2", "chain-a", 8, 9, &h(9)))
                .to_bytes(),
        );
        let r = record();
        let seal = seal_ed(&r);
        let mut v = export(serde_json::json!([with_seal(&r, &seal)]));
        v["checkpoints"] = serde_json::json!([{"seq_start": 8, "seq_end": 9, "head_hash": h(9), "signature": sig, "public_key": pk}]);
        let report = verify_audit_chain(&v, std::slice::from_ref(&pk));
        assert!(report.ok, "{:?}", report.findings);
        assert!(!report.codes().contains(&codes::UNATTESTED));
        v["checkpoints"][0]["head_hash"] = h(8).into();
        let report = verify_audit_chain(&v, &[pk]);
        assert!(report.codes().contains(&codes::CHECKPOINT_FORGED));
    }
}
