// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The MCP Skills extension on Brutor's Agent Skills server (outbound,
//! read-only, **Beta**).
//!
//! Pinned to ext-skills **v0.1.0** (tag `26f41b51fca69fecaf93c8a5a72f8ea37355101d`,
//! Apache-2.0): the normative text `specification/beta/skills.mdx`, the types
//! `schema/beta/schema.ts` and `schema.json`, base protocol `2026-07-28`.
//! The tests validate every answer against that `schema.json`
//! (`tests/fixtures/mcp_skills_ext/`, with its NOTICE).
//!
//! Off unless the tenant switches it on (`tenants.skills_mcp_extension`,
//! default false). On, the server declares
//! `capabilities.extensions["io.modelcontextprotocol/skills"] =
//! {"directoryRead": true}` in its `server/discover` result (it declares
//! `resources` already, which the extension requires) and answers, for
//! callers in the 2026-07-28 dialect:
//!
//! | method | answer |
//! |---|---|
//! | `skills/list` | the caller's distributable skills, one complete entry each, by name; `cursor` / `nextCursor` pages (an entry is never split), `ttlMs`, `cacheScope: private` |
//! | `skills/get` | `{skill, ttlMs, cacheScope}` for the URI of a SKILL.md |
//! | `resources/directory/read` | the direct children of a directory of a served skill (`inode/directory` for subdirectories), paged |
//! | `resources/read` of a `skill://` URI | the file's bytes (`text`, or `blob` for a binary asset) |
//!
//! The legacy `initialize` handshake (`2024-11-05`) never declares it: the
//! extension is defined against 2026-07-28 and declared in `server/discover`,
//! and its requests carry that revision's request metadata. A request in the
//! legacy dialect is refused (`-32602`). With the switch off the methods do
//! not exist (`-32601`) and a `skill://` read is an unknown resource.
//!
//! ## What is served
//!
//! Only a version the caller may use whose standard distribution is on and
//! cleared by admission (`services::skill_distribution`), within the
//! extension's per-skill limits (512 files, 16 MiB; a larger skill is not
//! served at all, never cut), and not refused by the AI System contract. A
//! version in governed remote execution only (the default) is not served:
//! nothing is advertised that cannot be fetched whole. Anything else is
//! answered exactly as a skill that does not exist: the same code
//! (`-32602`) and the same message, for an unknown name, another group's
//! version, an old or revoked version, distribution off, admission
//! blocking, another tenant's skill and a guessed path.
//!
//! ## URIs
//!
//! `skill://<name>/<version>/<name>/<file-path>`: the skill path is
//! `<name>/<version>/<name>`, whose last segment is the skill's `name` (the
//! extension's MUST) and whose prefix pins the version ("Servers MAY organize
//! skills hierarchically by domain, team, version, or any other axis"). A
//! URI therefore names immutable content: a published version's files never
//! change (the database's version lock), and a new version is a new URI.
//! `skill://<name>@<version>/...` is not used: `@` in the authority is
//! RFC 3986's userinfo delimiter, and the last segment must be the name
//! alone. Path segments are percent-encoded outside RFC 3986's unreserved
//! characters; a URI is matched exactly as it is advertised.
//!
//! An entry's `_meta` carries Brutor's identity of the version under
//! Brutor's own prefix (`ai.brutor/`): the extension reserves
//! `io.modelcontextprotocol.skills/` for keys it defines (it defines none)
//! and tells intermediaries to use their own.
//!
//! ## Records and caching
//!
//! Each `skills/get`, `resources/read` and `resources/directory/read` that
//! serves a skill is recorded as `ai.brutor/skill-evidence/v1` with
//! `delivery_mode` and `event` `distribution` (distributed, execution
//! unobserved) on the request's row, which names the version. Every answer
//! is `cacheScope: private` (it is the caller's authorisation) with a short
//! `ttlMs`; there is no list-changed notification in the extension. The
//! gateway decides who may receive what on every request; it caches only a
//! version's content description (`skill_distribution`).

use base64::Engine as _;
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};

use crate::models::auth::AuthContext;
use crate::models::db::{AgentSkill, McpServer};
use crate::services::SharedState;
use crate::services::skill_bundle::BundleFile;
use crate::services::skill_distribution::{self, Distributable, NotDistributed, ReadFailure};

pub use crate::services::mcp_skills_ext::EXTENSION_ID;

/// The pinned release of the extension.
pub const EXT_SKILLS_VERSION: &str = "v0.1.0";
/// Its tag's commit.
pub const EXT_SKILLS_COMMIT: &str = "26f41b51fca69fecaf93c8a5a72f8ea37355101d";

/// The URI scheme.
pub const SCHEME: &str = "skill://";
/// The media type of a directory resource.
pub const DIRECTORY_MIME: &str = "inode/directory";

/// Per-skill limits (the extension's "Limits"): a skill over either is not served.
pub const MAX_RESOURCES: usize = 512;
pub const MAX_BYTES: u64 = 16 * 1024 * 1024;

/// Entries (or directory children) per page.
pub const PAGE_SIZE: usize = 50;

/// `ttlMs` of every answer: one minute, like the server's `tools/list`, so a
/// revocation or a switch turned off reaches a caching host within it.
pub const TTL_MS: u64 = 60_000;

/// `_meta` keys of an entry (Brutor's prefix).
pub mod meta {
    pub const VERSION: &str = "ai.brutor/skill-version";
    pub const CONTENT_HASH: &str = "ai.brutor/content-hash";
    pub const BUNDLE_DIGEST: &str = "ai.brutor/bundle-digest";
    pub const DELIVERY: &str = "ai.brutor/delivery";
}

/// JSON-RPC codes.
pub const INVALID_PARAMS: i32 = -32602;
pub const METHOD_NOT_FOUND: i32 = -32601;
pub const INTERNAL_ERROR: i32 = -32603;

/// The extension's settings in a capabilities declaration.
pub fn declaration() -> Value {
    json!({"directoryRead": true})
}

/// The extension's methods, as this server answers them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    List,
    Get,
    DirectoryRead,
    Read,
}

impl Method {
    /// The extension's method a request is, if it is one: `skills/*`,
    /// `resources/directory/read`, and `resources/read` of a `skill://` URI.
    pub fn of(rpc_method: &str, params: &Value) -> Option<Method> {
        match rpc_method {
            "skills/list" => Some(Method::List),
            "skills/get" => Some(Method::Get),
            "resources/directory/read" => Some(Method::DirectoryRead),
            "resources/read"
                if params
                    .get("uri")
                    .and_then(Value::as_str)
                    .is_some_and(|u| u.starts_with(SCHEME)) =>
            {
                Some(Method::Read)
            }
            _ => None,
        }
    }

    /// The answer when the tenant's switch is off: the methods do not exist,
    /// and a `skill://` URI is an unknown resource.
    pub fn off(self, params: &Value) -> ExtError {
        match self {
            Method::Read => not_served(params.get("uri").and_then(Value::as_str).unwrap_or("")),
            _ => ExtError::new(METHOD_NOT_FOUND, "Method not found"),
        }
    }
}

/// A JSON-RPC error of the extension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtError {
    pub code: i32,
    pub message: String,
}

impl ExtError {
    fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// THE answer for anything not served to this caller: one code and one
/// message, whatever the reason.
pub fn not_served(uri: &str) -> ExtError {
    // The caller's own text, bounded and without control characters.
    let shown: String = uri.chars().filter(|c| !c.is_control()).take(512).collect();
    ExtError::new(
        INVALID_PARAMS,
        format!("No skill resource is served at {shown}"),
    )
}

fn internal(message: &str) -> ExtError {
    ExtError::new(INTERNAL_ERROR, message)
}

fn db_error(e: sqlx::Error) -> ExtError {
    crate::services::db_errors::record(&e);
    tracing::error!(error = %e, "skills store unreadable; refusing (fail closed)");
    internal("The skills store could not be read; retry")
}

// ---------------------------------------------------------------------------
// URIs
// ---------------------------------------------------------------------------

/// RFC 3986 unreserved characters.
fn unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// One path segment, percent-encoded outside the unreserved characters.
fn encode_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for b in segment.bytes() {
        if unreserved(b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A skill name or version this server puts in a URI as it is: unreserved
/// characters only, not `.` or `..`.
fn plain_segment(s: &str) -> bool {
    !s.is_empty() && s != "." && s != ".." && s.bytes().all(unreserved)
}

/// The skill path of a version: `<name>/<version>/<name>`. `None` when the
/// name or version cannot stand in a URI as it is (such a version is not
/// served).
pub fn skill_path(name: &str, version: &str) -> Option<String> {
    (plain_segment(name) && plain_segment(version)).then(|| format!("{name}/{version}/{name}"))
}

/// The URI of the file at `path` of the version at `skill_path`.
pub fn file_uri(skill_path: &str, path: &str) -> String {
    let encoded: Vec<String> = path.split('/').map(encode_segment).collect();
    format!("{SCHEME}{skill_path}/{}", encoded.join("/"))
}

/// The URI of the directory `dir` ("" is the skill's root) of the version.
pub fn dir_uri(skill_path: &str, dir: &str) -> String {
    if dir.is_empty() {
        format!("{SCHEME}{skill_path}")
    } else {
        file_uri(skill_path, dir)
    }
}

/// The name and version a `skill://` URI names, and the rest of it (the
/// encoded file or directory path, "" for the root). `None` for a URI that
/// is not one of this server's shape.
pub fn parse_uri(uri: &str) -> Option<(&str, &str, &str)> {
    let rest = uri.strip_prefix(SCHEME)?;
    let mut parts = rest.splitn(4, '/');
    let name = parts.next()?;
    let version = parts.next()?;
    let again = parts.next()?;
    let tail = parts.next().unwrap_or("");
    (plain_segment(name) && plain_segment(version) && again == name)
        .then_some((name, version, tail))
}

// ---------------------------------------------------------------------------
// Cursors
// ---------------------------------------------------------------------------

/// What a cursor is bound to: the tenant, the principal, its scoping group
/// and the listing (`skills/list`, or one directory's URI). A cursor carries
/// no authority (every page is the caller's authorised view, decided again);
/// the binding refuses a cursor made for another caller or listing.
fn binding(auth: &AuthContext, group: Option<&str>, listing: &str) -> String {
    let mut h = Sha256::new();
    for part in [
        auth.tenant_id.as_str(),
        &crate::services::mcp_limits::principal_key(auth),
        group.unwrap_or(""),
        listing,
    ] {
        h.update(part.as_bytes());
        h.update([0u8]);
    }
    hex::encode(h.finalize())[..32].to_string()
}

/// The opaque cursor after `last`.
pub fn encode_cursor(auth: &AuthContext, group: Option<&str>, listing: &str, last: &str) -> String {
    let text = format!("v1\n{}\n{last}", binding(auth, group, listing));
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(text.as_bytes())
}

/// The position a cursor names: the key after which the page starts. `Err`
/// for a cursor this server did not make for this caller and listing.
pub fn decode_cursor(
    auth: &AuthContext,
    group: Option<&str>,
    listing: &str,
    cursor: &str,
) -> Result<String, ExtError> {
    let invalid = || ExtError::new(INVALID_PARAMS, "Invalid cursor");
    if cursor.len() > 2048 {
        return Err(invalid());
    }
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(cursor.as_bytes())
        .map_err(|_| invalid())?;
    let text = String::from_utf8(bytes).map_err(|_| invalid())?;
    let mut parts = text.splitn(3, '\n');
    if parts.next() != Some("v1") {
        return Err(invalid());
    }
    if parts.next() != Some(binding(auth, group, listing).as_str()) {
        return Err(invalid());
    }
    let last = parts.next().ok_or_else(invalid)?;
    if last.is_empty() || last.chars().any(char::is_control) {
        return Err(invalid());
    }
    Ok(last.to_string())
}

/// The request's `cursor`: absent, or a string.
fn cursor_param(params: &Value) -> Result<Option<&str>, ExtError> {
    match params.get("cursor") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(ExtError::new(INVALID_PARAMS, "Invalid cursor")),
    }
}

/// The request's `uri`, a string.
fn uri_param(params: &Value) -> Result<&str, ExtError> {
    params
        .get("uri")
        .and_then(Value::as_str)
        .ok_or_else(|| ExtError::new(INVALID_PARAMS, "params.uri is required (a string)"))
}

// ---------------------------------------------------------------------------
// Entries
// ---------------------------------------------------------------------------

/// Whether a version is within the extension's per-skill limits.
pub fn within_limits(d: &Distributable) -> bool {
    let m = &d.entry.manifest;
    m.files.len() <= MAX_RESOURCES && m.total_bytes() <= MAX_BYTES
}

/// The `Skill` entry of a distributable version. `None` when its name or
/// version cannot stand in a URI.
pub fn entry(d: &Distributable) -> Option<Value> {
    let path = skill_path(&d.skill.name, &d.skill.version)?;
    let resources: Vec<Value> = d
        .entry
        .manifest
        .files
        .iter()
        .map(|f| {
            json!({
                "uri": file_uri(&path, &f.path),
                "digest": f.digest(),
                "size": f.length,
            })
        })
        .collect();
    Some(json!({
        "uri": file_uri(&path, crate::services::skill_bundle::SKILL_MD_PATH),
        "frontmatter": Value::Object(d.entry.frontmatter.clone()),
        "resources": resources,
        "_meta": {
            meta::VERSION: d.skill.version,
            meta::CONTENT_HASH: d.entry.content_hash,
            meta::BUNDLE_DIGEST: d.entry.manifest.bundle_digest,
            meta::DELIVERY: "distribution",
        },
    }))
}

/// The file of `d` an exact URI names.
fn file_at<'a>(d: &'a Distributable, uri: &str) -> Option<&'a BundleFile> {
    let path = skill_path(&d.skill.name, &d.skill.version)?;
    d.entry
        .manifest
        .files
        .iter()
        .find(|f| file_uri(&path, &f.path) == uri)
}

/// Every directory of `d` ("" is the root), from its files' paths.
fn directories(d: &Distributable) -> std::collections::BTreeSet<String> {
    let mut dirs = std::collections::BTreeSet::from([String::new()]);
    for f in &d.entry.manifest.files {
        let mut acc = String::new();
        let segments: Vec<&str> = f.path.split('/').collect();
        for seg in &segments[..segments.len() - 1] {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(seg);
            dirs.insert(acc.clone());
        }
    }
    dirs
}

// ---------------------------------------------------------------------------
// The caller
// ---------------------------------------------------------------------------

/// Who is asking: the tenant-scoped auth, the scoping group (which version a
/// name reaches), and the group an execution would run in (the contract's
/// and the record's).
pub struct Caller {
    pub auth: AuthContext,
    pub group: Option<String>,
    pub exec_group: Option<String>,
}

impl Caller {
    pub async fn of(
        state: &SharedState,
        server: &McpServer,
        auth: &AuthContext,
    ) -> Result<Caller, ExtError> {
        let auth = crate::services::system_server::with_tenant(auth, server);
        let group = crate::services::system_server::resolve_scoping_group_ids(&state.db, &auth)
            .await
            .map_err(db_error)?
            .into_iter()
            .next();
        let tenant_id = auth.tenant_id.clone();
        // The checked lookup: a failure read as "no group" would skip the AI
        // System's contract.
        let exec_group =
            crate::services::usage::resolve_target_group_checked(&state.db, &auth, &tenant_id)
                .await
                .map_err(db_error)?
                .map(|g| g.id);
        Ok(Caller {
            auth,
            group,
            exec_group,
        })
    }
}

/// The version of `name` this caller is served, distributable now and within
/// the limits, or why not (`None`).
async fn served(
    state: &SharedState,
    caller: &Caller,
    name: &str,
) -> Result<Option<Distributable>, ExtError> {
    let Some(skill) = crate::services::skill_orchestrator::resolve_skill_for_group(
        &state.db,
        &caller.auth.tenant_id,
        name,
        caller.group.as_deref(),
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e.message, "skill resolution failed; refusing (fail closed)");
        internal("The skills store could not be read; retry")
    })?
    else {
        return Ok(None);
    };
    distributable(state, skill).await
}

async fn distributable(
    state: &SharedState,
    skill: AgentSkill,
) -> Result<Option<Distributable>, ExtError> {
    match skill_distribution::distributable(&state.db, &state.skill_cache, skill)
        .await
        .map_err(db_error)?
    {
        Ok(d) if within_limits(&d) && skill_path(&d.skill.name, &d.skill.version).is_some() => {
            Ok(Some(d))
        }
        Ok(d) => {
            tracing::debug!(skill_id = %d.skill.id, "a distributable version is over the MCP Skills extension's limits; not served");
            Ok(None)
        }
        Err(NotDistributed::Off | NotDistributed::NotCleared) => Ok(None),
        Err(NotDistributed::Integrity(_)) => Ok(None),
    }
}

/// The served version a `skill://` URI names, or `None` (not served).
async fn served_at<'u>(
    state: &SharedState,
    caller: &Caller,
    uri: &'u str,
) -> Result<Option<(Distributable, &'u str)>, ExtError> {
    let Some((name, version, tail)) = parse_uri(uri) else {
        return Ok(None);
    };
    let Some(d) = served(state, caller, name).await? else {
        return Ok(None);
    };
    // Another version than the one the caller is served: not served.
    Ok((d.skill.version == version).then_some((d, tail)))
}

/// Record the outcome on the request's row (`system_server`'s verdict) and,
/// for a distribution, admit it by the contract (recording its evidence).
async fn distribute(state: &SharedState, caller: &Caller, d: &Distributable) -> Result<(), ()> {
    use crate::services::system_server::note_distribution;
    match skill_distribution::admit(state, caller.exec_group.as_deref(), &d.skill).await {
        Ok(_) => {
            note_distribution(
                Some(&d.skill.id),
                caller.exec_group.as_deref(),
                200,
                None,
                false,
                false,
            );
            Ok(())
        }
        Err(refusal) => {
            note_distribution(
                Some(&d.skill.id),
                caller.exec_group.as_deref(),
                refusal.status(),
                Some(refusal.message()),
                matches!(
                    refusal,
                    crate::services::skill_contract::Refusal::Undeclared { .. }
                ),
                false,
            );
            Err(())
        }
    }
}

/// Record a request answered as not served, with the audit facts of the
/// name it names (never shown to the caller).
async fn record_not_served(state: &SharedState, caller: &Caller, uri: &str) {
    let (skill_id, status) = match parse_uri(uri) {
        Some((name, ..)) => {
            crate::services::system_server::unavailable_audit(
                &state.db,
                &caller.auth.tenant_id,
                name,
            )
            .await
        }
        None => (None, 404),
    };
    crate::services::system_server::note_distribution(
        skill_id.as_deref(),
        caller.exec_group.as_deref(),
        status,
        Some("not served"),
        true,
        false,
    );
}

// ---------------------------------------------------------------------------
// The methods
// ---------------------------------------------------------------------------

/// Answer one of the extension's methods for a caller of a tenant whose
/// switch is on, in the 2026-07-28 dialect. The result without its
/// `resultType` / `ttlMs` / `cacheScope` (the caller stamps them).
pub async fn handle(
    state: &SharedState,
    server: &McpServer,
    auth: &AuthContext,
    method: Method,
    params: &Value,
) -> Result<Value, ExtError> {
    let caller = Caller::of(state, server, auth).await?;
    match method {
        Method::List => list(state, &caller, params).await,
        Method::Get => get(state, &caller, params).await,
        Method::Read => read(state, &caller, params).await,
        Method::DirectoryRead => directory_read(state, &caller, params).await,
    }
}

async fn list(state: &SharedState, caller: &Caller, params: &Value) -> Result<Value, ExtError> {
    const LISTING: &str = "skills/list";
    let after = match cursor_param(params)? {
        Some(c) => Some(decode_cursor(
            &caller.auth,
            caller.group.as_deref(),
            LISTING,
            c,
        )?),
        None => None,
    };
    let groups: Vec<String> = caller.group.iter().cloned().collect();
    let mut names: Vec<String> = crate::services::system_server::allowed_skill_names_for_groups(
        &state.db,
        &caller.auth.tenant_id,
        &groups,
    )
    .await
    .map_err(db_error)?
    .into_iter()
    .filter(|n| after.as_deref().is_none_or(|a| n.as_str() > a))
    .collect();
    names.sort();
    // The contract's verdict, once for the listing: a version it refuses is
    // not listed (it would not be served).
    let declared = crate::services::skill_contract::declared_for(
        &state.db,
        &caller.auth.tenant_id,
        caller.exec_group.as_deref(),
    )
    .await
    .map_err(db_error)?;
    let mut skills = Vec::new();
    let mut last: Option<String> = None;
    let mut more = false;
    for name in &names {
        if skills.len() == PAGE_SIZE {
            more = true;
            break;
        }
        last = Some(name.clone());
        let Some(d) = served(state, caller, name).await? else {
            continue;
        };
        use crate::services::skill_contract::{Conformance, judge};
        match judge(declared.as_deref(), &d.skill) {
            Conformance::Revoked => continue,
            Conformance::Undeclared(_) if declared.as_deref().is_some_and(|x| x.enforcing) => {
                continue;
            }
            _ => {}
        }
        if let Some(e) = entry(&d) {
            skills.push(e);
        }
    }
    let mut result = json!({ "skills": skills });
    if more && let Some(last) = last {
        result["nextCursor"] = Value::String(encode_cursor(
            &caller.auth,
            caller.group.as_deref(),
            LISTING,
            &last,
        ));
    }
    Ok(result)
}

async fn get(state: &SharedState, caller: &Caller, params: &Value) -> Result<Value, ExtError> {
    let uri = uri_param(params)?;
    let Some((d, tail)) = served_at(state, caller, uri).await? else {
        record_not_served(state, caller, uri).await;
        return Err(not_served(uri));
    };
    // The URI of the skill's SKILL.md, exactly.
    if tail != crate::services::skill_bundle::SKILL_MD_PATH {
        record_not_served(state, caller, uri).await;
        return Err(not_served(uri));
    }
    let Some(skill) = entry(&d) else {
        return Err(not_served(uri));
    };
    if distribute(state, caller, &d).await.is_err() {
        return Err(not_served(uri));
    }
    Ok(json!({ "skill": skill }))
}

async fn read(state: &SharedState, caller: &Caller, params: &Value) -> Result<Value, ExtError> {
    let uri = uri_param(params)?;
    let Some((d, _)) = served_at(state, caller, uri).await? else {
        record_not_served(state, caller, uri).await;
        return Err(not_served(uri));
    };
    let Some(file) = file_at(&d, uri).cloned() else {
        record_not_served(state, caller, uri).await;
        return Err(not_served(uri));
    };
    if distribute(state, caller, &d).await.is_err() {
        return Err(not_served(uri));
    }
    let content = match skill_distribution::read_file(&state.db, &d, &file).await {
        Ok(c) => c,
        Err(ReadFailure::Db(e)) => return Err(db_error(e)),
        Err(ReadFailure::Mismatch(why)) => {
            tracing::error!(skill_id = %d.skill.id, reason = %why,
                "a distributed file does not match its manifest; refusing (fail closed)");
            crate::services::system_server::note_distribution(
                Some(&d.skill.id),
                caller.exec_group.as_deref(),
                502,
                Some("the file does not match the version's manifest"),
                false,
                false,
            );
            return Err(internal(
                "The file does not match the skill version's manifest; it is not served",
            ));
        }
    };
    let mut contents = Map::new();
    contents.insert("uri".into(), json!(uri));
    contents.insert("mimeType".into(), json!(content.mime_type));
    match (content.is_text, String::from_utf8(content.bytes)) {
        (true, Ok(text)) => {
            // The tenant's skill output guardrails see what leaves; content
            // they would change or block is not served (its digest is fixed).
            match crate::services::system_server::guard_distributed_text(state, &caller.auth, &text)
                .await
            {
                Ok(()) => {}
                Err(message) => {
                    crate::services::system_server::note_distribution(
                        Some(&d.skill.id),
                        caller.exec_group.as_deref(),
                        403,
                        Some(&message),
                        false,
                        true,
                    );
                    return Err(internal(&message));
                }
            }
            contents.insert("text".into(), Value::String(text));
        }
        (_, Ok(text)) => {
            contents.insert(
                "blob".into(),
                json!(base64::engine::general_purpose::STANDARD.encode(text.as_bytes())),
            );
        }
        (_, Err(e)) => {
            contents.insert(
                "blob".into(),
                json!(base64::engine::general_purpose::STANDARD.encode(e.as_bytes())),
            );
        }
    }
    Ok(json!({ "contents": [Value::Object(contents)] }))
}

async fn directory_read(
    state: &SharedState,
    caller: &Caller,
    params: &Value,
) -> Result<Value, ExtError> {
    let uri = uri_param(params)?;
    let Some((d, _)) = served_at(state, caller, uri).await? else {
        record_not_served(state, caller, uri).await;
        return Err(not_served(uri));
    };
    let Some(path) = skill_path(&d.skill.name, &d.skill.version) else {
        return Err(not_served(uri));
    };
    let dirs = directories(&d);
    let Some(dir) = dirs.iter().find(|dir| dir_uri(&path, dir) == uri).cloned() else {
        // A file, or nothing: not a directory resource of a served skill.
        record_not_served(state, caller, uri).await;
        return Err(not_served(uri));
    };
    let after = match cursor_param(params)? {
        Some(c) => Some(decode_cursor(
            &caller.auth,
            caller.group.as_deref(),
            uri,
            c,
        )?),
        None => None,
    };
    if distribute(state, caller, &d).await.is_err() {
        return Err(not_served(uri));
    }
    let mimes = skill_distribution::media_types(&state.db, &d.skill.tenant_id, &d.skill.id)
        .await
        .map_err(db_error)?;
    let parent_of = |p: &str| {
        p.rsplit_once('/')
            .map_or("", |(parent, _)| parent)
            .to_string()
    };
    let base = |p: &str| p.rsplit_once('/').map_or(p, |(_, b)| b).to_string();
    // (name, resource), sorted by name; subdirectories and files together.
    let mut children: Vec<(String, Value)> = Vec::new();
    for sub in dirs.iter().filter(|s| !s.is_empty() && parent_of(s) == dir) {
        children.push((
            base(sub),
            json!({"uri": dir_uri(&path, sub), "name": base(sub), "mimeType": DIRECTORY_MIME}),
        ));
    }
    for f in d
        .entry
        .manifest
        .files
        .iter()
        .filter(|f| parent_of(&f.path) == dir)
    {
        let mime = mimes
            .get(&f.path)
            .cloned()
            .unwrap_or_else(|| "application/octet-stream".into());
        children.push((
            base(&f.path),
            json!({"uri": file_uri(&path, &f.path), "name": base(&f.path), "mimeType": mime,
                   "size": f.length}),
        ));
    }
    children.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let page: Vec<(String, Value)> = children
        .into_iter()
        .filter(|(n, _)| after.as_deref().is_none_or(|a| n.as_str() > a))
        .collect();
    let more = page.len() > PAGE_SIZE;
    let page: Vec<(String, Value)> = page.into_iter().take(PAGE_SIZE).collect();
    let mut result = json!({
        "resources": page.iter().map(|(_, r)| r.clone()).collect::<Vec<_>>(),
    });
    if more && let Some((last, _)) = page.last() {
        result["nextCursor"] = Value::String(encode_cursor(
            &caller.auth,
            caller.group.as_deref(),
            uri,
            last,
        ));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_uri_pins_the_version_and_ends_its_skill_path_with_the_name() {
        let p = skill_path("pdf-tools", "1.2.0").unwrap();
        assert_eq!(p, "pdf-tools/1.2.0/pdf-tools");
        assert_eq!(
            file_uri(&p, "SKILL.md"),
            "skill://pdf-tools/1.2.0/pdf-tools/SKILL.md"
        );
        assert_eq!(
            file_uri(&p, "references/a b%.md"),
            "skill://pdf-tools/1.2.0/pdf-tools/references/a%20b%25.md"
        );
        assert_eq!(dir_uri(&p, ""), "skill://pdf-tools/1.2.0/pdf-tools");
        assert_eq!(
            parse_uri("skill://pdf-tools/1.2.0/pdf-tools/scripts/x.py"),
            Some(("pdf-tools", "1.2.0", "scripts/x.py"))
        );
        assert_eq!(
            parse_uri("skill://pdf-tools/1.2.0/pdf-tools"),
            Some(("pdf-tools", "1.2.0", ""))
        );
        for bad in [
            "skill://pdf-tools/1.2.0/other/SKILL.md",
            "skill://pdf-tools@1.2.0/SKILL.md",
            "skill://pdf-tools/SKILL.md",
            "skill://../1.2.0/../SKILL.md",
            "file:///etc/passwd",
        ] {
            assert_eq!(parse_uri(bad), None, "{bad}");
        }
        assert_eq!(skill_path("a/b", "1.0.0"), None);
        assert_eq!(skill_path("a", "1.0.0+x"), None);
    }

    #[test]
    fn only_the_extensions_requests_are_its_methods() {
        let none = json!({});
        assert_eq!(Method::of("skills/list", &none), Some(Method::List));
        assert_eq!(Method::of("skills/get", &none), Some(Method::Get));
        assert_eq!(
            Method::of("resources/directory/read", &none),
            Some(Method::DirectoryRead)
        );
        assert_eq!(
            Method::of(
                "resources/read",
                &json!({"uri": "skill://a/1.0.0/a/SKILL.md"})
            ),
            Some(Method::Read)
        );
        assert_eq!(
            Method::of("resources/read", &json!({"uri": "file:///x"})),
            None
        );
        assert_eq!(Method::of("tools/list", &none), None);
        assert_eq!(
            Method::List.off(&none),
            ExtError::new(METHOD_NOT_FOUND, "Method not found")
        );
        assert_eq!(
            Method::Read
                .off(&json!({"uri": "skill://a/1.0.0/a/SKILL.md"}))
                .code,
            INVALID_PARAMS
        );
    }

    fn auth(tenant: &str, key: &str) -> AuthContext {
        let mut a =
            crate::models::auth::make_auth_context(crate::models::auth::AuthType::ApiKey, tenant);
        a.api_key_id = Some(key.to_string());
        a
    }

    #[test]
    fn a_cursor_is_bound_to_its_caller_and_listing() {
        let a = auth("t1", "k1");
        let c = encode_cursor(&a, Some("g1"), "skills/list", "alpha");
        assert_eq!(
            decode_cursor(&a, Some("g1"), "skills/list", &c).unwrap(),
            "alpha"
        );
        for (who, group, listing) in [
            (auth("t2", "k1"), Some("g1"), "skills/list"),
            (auth("t1", "k2"), Some("g1"), "skills/list"),
            (auth("t1", "k1"), Some("g2"), "skills/list"),
            (auth("t1", "k1"), Some("g1"), "skill://a/1.0.0/a"),
        ] {
            assert!(decode_cursor(&who, group, listing, &c).is_err());
        }
        // Tampered: another position under a forged binding, or garbage.
        let forged = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(format!("v1\n{}\nzeta", "0".repeat(32)));
        for bad in [forged.as_str(), "!!", "", &"A".repeat(4096)] {
            assert_eq!(
                decode_cursor(&a, Some("g1"), "skills/list", bad).unwrap_err(),
                ExtError::new(INVALID_PARAMS, "Invalid cursor")
            );
        }
    }

    #[test]
    fn not_served_is_one_answer() {
        let e = not_served("skill://x/1.0.0/x/SKILL.md");
        assert_eq!(e.code, INVALID_PARAMS);
        assert_eq!(
            e.message,
            "No skill resource is served at skill://x/1.0.0/x/SKILL.md"
        );
        assert!(!not_served("skill://x\n/").message.contains('\n'));
    }
}
