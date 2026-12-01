// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Standard distribution of an Agent Skill version (Community).
//!
//! Governed remote execution is the default: a skill's content reaches an
//! agent through the Agent Skills server's tools and its scripts run in the
//! skill runner. **Standard distribution** hands a caller the version's
//! complete files to run on their own host, over two surfaces that share
//! this module: the MCP Skills extension (`services::mcp_skills_server`,
//! Beta) and the Portal's local install (Enterprise UI,
//! `enterprise/src/routes/portal_skills.rs`). The gateway sees the
//! distribution, never the execution: each one is recorded as
//! `ai.brutor/skill-evidence/v1` with `delivery_mode` and `event`
//! `distribution` ("distributed, execution unobserved").
//!
//! A version is distributed to a caller only when all of these hold, each
//! read from Postgres on every request (nothing here decides from a cache):
//!
//! 1. the caller's group resolves the name to exactly this version
//!    (`skill_orchestrator::resolve_skill_for_group`: assignment, pins, the
//!    active version; published and enabled; never revoked);
//! 2. an administrator switched its distribution on
//!    (`agent_skills.distribution_enabled`, default off);
//! 3. admission clears it: the clearance the Control Plane stored
//!    (`agent_skill_distribution_clearances`, its
//!    `app/services/agent_skill_distribution.py`) is admitted, for the
//!    version's content hash, under the tenant's admission policy version in
//!    force, and not past `valid_until`;
//! 4. its content manifest holds (format 2, its SHA-256 is the content hash,
//!    its `bundle` line is the stored bundle digest) and its canonical
//!    SKILL.md's frontmatter reads in its canonical form.
//!
//! Every file handed over is checked against its manifest line first (its
//! SHA-256 and length over the raw bytes): a file whose bytes changed under
//! the manifest is never served, whatever was cached.
//!
//! What is cached (`AgentSkillCache::distribution_entry`) is the version's
//! content description only (its manifest files and frontmatter), keyed by
//! tenant, version and content hash: immutable once published, and dropped
//! with the version's invalidation. Who may receive it is never cached.

use std::sync::Arc;

use base64::Engine as _;
use serde_json::{Map, Value};
use sqlx::PgPool;

use crate::models::db::AgentSkill;
use crate::services::skill_bundle::{self, BundleFile, BundleManifest, FileKind};
use crate::services::skill_frontmatter;

/// The content description of one distributable version: its files (from the
/// manifest) and its frontmatter. Immutable for a content hash.
#[derive(Debug, Clone, PartialEq)]
pub struct DistributionEntry {
    pub skill_id: String,
    pub content_hash: String,
    pub manifest: BundleManifest,
    pub frontmatter: Map<String, Value>,
}

/// A version the caller may be handed, with its content description.
#[derive(Debug, Clone)]
pub struct Distributable {
    pub skill: AgentSkill,
    pub entry: Arc<DistributionEntry>,
}

/// The row a distribution reads: the switch, the canonical SKILL.md, the
/// manifest, and whether admission's clearance is in force now.
#[derive(sqlx::FromRow)]
struct DistributionRow {
    distribution_enabled: bool,
    skill_md: Option<String>,
    content_manifest: Option<String>,
    content_hash: Option<String>,
    bundle_digest: Option<String>,
    cleared: bool,
}

/// The clearance in force for the version (`$1` skill id, `$2` tenant):
/// admitted, for the row's content hash, under the tenant's newest admission
/// policy version (0: the default, none stored), and not past `valid_until`.
const DISTRIBUTION_ROW: &str = r#"
SELECT s.distribution_enabled, s.skill_md, s.content_manifest, s.content_hash, s.bundle_digest,
       EXISTS (
         SELECT 1 FROM agent_skill_distribution_clearances c
         WHERE c.skill_id = s.id AND c.tenant_id = s.tenant_id AND c.admitted
           AND c.content_hash = s.content_hash
           AND (c.valid_until IS NULL OR c.valid_until > now())
           AND c.policy_version = COALESCE(
                 (SELECT max(p.version) FROM agent_skill_admission_policies p
                  WHERE p.tenant_id = s.tenant_id), 0)
       ) AS cleared
FROM agent_skills s
WHERE s.id = $1 AND s.tenant_id = $2
"#;

/// Why a version that resolved for the caller is not distributed (for the
/// record; a caller is answered the same as for a version that does not
/// exist).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotDistributed {
    /// `distribution_enabled` is off (the default): remote execution only.
    Off,
    /// Admission does not clear it now (blocked, stale, not decided yet).
    NotCleared,
    /// Its manifest or frontmatter does not hold: an integrity failure.
    Integrity(String),
}

/// Whether `skill` (a version the caller's group resolved, see the module
/// docs) is distributable now, and its content description. `Err`: the
/// database could not be read (the caller refuses, fail closed).
pub async fn distributable(
    db: &PgPool,
    cache: &crate::services::cache::skill_cache::AgentSkillCache,
    skill: AgentSkill,
) -> Result<Result<Distributable, NotDistributed>, sqlx::Error> {
    let started = cache.distribution_generation();
    let row: Option<DistributionRow> = sqlx::query_as(DISTRIBUTION_ROW)
        .bind(&skill.id)
        .bind(&skill.tenant_id)
        .fetch_optional(db)
        .await?;
    let Some(row) = row else {
        return Ok(Err(NotDistributed::Off));
    };
    if !row.distribution_enabled {
        return Ok(Err(NotDistributed::Off));
    }
    if !row.cleared {
        return Ok(Err(NotDistributed::NotCleared));
    }
    let (Some(skill_md), Some(manifest), Some(hash), Some(bundle)) = (
        row.skill_md,
        row.content_manifest,
        row.content_hash,
        row.bundle_digest,
    ) else {
        return Ok(Err(NotDistributed::Integrity(
            "the version has no content identity".into(),
        )));
    };
    // The row the caller resolved is the one read now.
    if skill.content_hash.as_deref() != Some(hash.as_str()) {
        return Ok(Err(NotDistributed::Integrity(
            "the version's content hash changed since it was resolved".into(),
        )));
    }
    if let Some(entry) = cache
        .distribution_entry(&skill.tenant_id, &skill.id, &hash)
        .await
    {
        return Ok(Ok(Distributable { skill, entry }));
    }
    let entry = match describe(&skill, &skill_md, &manifest, &hash, &bundle) {
        Ok(e) => Arc::new(e),
        Err(why) => {
            tracing::error!(skill_id = %skill.id, tenant_id = %skill.tenant_id, reason = %why,
                "a distributable version's content does not hold; not distributed (fail closed)");
            return Ok(Err(NotDistributed::Integrity(why)));
        }
    };
    cache
        .insert_distribution_entry(&skill.tenant_id, entry.clone(), started)
        .await;
    Ok(Ok(Distributable { skill, entry }))
}

/// The content description of a version from its stored identity. Pure.
pub fn describe(
    skill: &AgentSkill,
    skill_md: &str,
    manifest: &str,
    content_hash: &str,
    bundle_digest: &str,
) -> Result<DistributionEntry, String> {
    let manifest = skill_bundle::read_manifest(manifest, content_hash, bundle_digest)?;
    let md = manifest
        .file(skill_bundle::SKILL_MD_PATH)
        .ok_or("the manifest has no SKILL.md")?;
    if !md.matches(skill_md.as_bytes()) {
        return Err("the stored SKILL.md is not the manifest's".into());
    }
    let frontmatter = skill_frontmatter::parse(skill_md)?;
    if frontmatter.get("name").and_then(Value::as_str) != Some(skill.name.as_str()) {
        return Err("the SKILL.md's name is not the version's".into());
    }
    Ok(DistributionEntry {
        skill_id: skill.id.clone(),
        content_hash: content_hash.to_string(),
        manifest,
        frontmatter,
    })
}

/// One file's bytes, checked against its manifest line, with its media type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileContent {
    pub bytes: Vec<u8>,
    pub mime_type: String,
    /// Whether the file is text (UTF-8): served as `text`, else as `blob`.
    pub is_text: bool,
}

/// Why a file could not be handed over.
#[derive(Debug)]
pub enum ReadFailure {
    /// The database could not be read.
    Db(sqlx::Error),
    /// The stored bytes are not the manifest's (changed under it, or not
    /// stored): never served.
    Mismatch(String),
}

impl From<sqlx::Error> for ReadFailure {
    fn from(e: sqlx::Error) -> Self {
        ReadFailure::Db(e)
    }
}

/// The media type of a script, by its language.
fn script_mime(language: &str) -> &'static str {
    match language {
        "PYTHON" => "text/x-python",
        "JAVASCRIPT" => "text/javascript",
        "TYPESCRIPT" => "text/x-typescript",
        "BASH" => "text/x-shellscript",
        _ => "text/plain",
    }
}

/// The media types of every file of a version (path -> type): SKILL.md is
/// `text/markdown`, a script's by its language, a resource's and an
/// asset's as stored (else `text/plain` and `application/octet-stream`).
pub async fn media_types(
    db: &PgPool,
    tenant_id: &str,
    skill_id: &str,
) -> Result<std::collections::HashMap<String, String>, sqlx::Error> {
    let rows: Vec<(String, Option<String>, String)> = sqlx::query_as(
        r#"SELECT filename, language::text, 'script' FROM agent_skill_scripts
             WHERE tenant_id = $1 AND skill_id = $2
           UNION ALL
           SELECT filename, mime_type, 'resource' FROM agent_skill_resources
             WHERE tenant_id = $1 AND skill_id = $2
           UNION ALL
           SELECT filename, mime_type, 'asset' FROM agent_skill_assets
             WHERE tenant_id = $1 AND skill_id = $2"#,
    )
    .bind(tenant_id)
    .bind(skill_id)
    .fetch_all(db)
    .await?;
    let mut out: std::collections::HashMap<String, String> = rows
        .into_iter()
        .map(|(path, kind_type, kind)| {
            let mime = match kind.as_str() {
                "script" => script_mime(kind_type.as_deref().unwrap_or("")).to_string(),
                "resource" => kind_type.unwrap_or_else(|| "text/plain".into()),
                _ => kind_type.unwrap_or_else(|| "application/octet-stream".into()),
            };
            (path, mime)
        })
        .collect();
    out.insert(skill_bundle::SKILL_MD_PATH.into(), "text/markdown".into());
    Ok(out)
}

/// Read one file of `d` and check it against its manifest line.
pub async fn read_file(
    db: &PgPool,
    d: &Distributable,
    file: &BundleFile,
) -> Result<FileContent, ReadFailure> {
    let (tenant, skill_id) = (&d.skill.tenant_id, &d.skill.id);
    let (bytes, mime, is_text) = match file.kind {
        FileKind::SkillMd => {
            let md: Option<Option<String>> = sqlx::query_scalar(
                "SELECT skill_md FROM agent_skills WHERE id = $1 AND tenant_id = $2",
            )
            .bind(skill_id)
            .bind(tenant)
            .fetch_optional(db)
            .await?;
            (
                md.flatten().map(String::into_bytes),
                "text/markdown".to_string(),
                true,
            )
        }
        FileKind::Script => {
            let row: Option<(String, String)> = sqlx::query_as(
                "SELECT script_content, language::text FROM agent_skill_scripts \
                 WHERE tenant_id = $1 AND skill_id = $2 AND filename = $3",
            )
            .bind(tenant)
            .bind(skill_id)
            .bind(&file.path)
            .fetch_optional(db)
            .await?;
            match row {
                Some((c, lang)) => (Some(c.into_bytes()), script_mime(&lang).to_string(), true),
                None => (None, String::new(), true),
            }
        }
        FileKind::Resource => {
            let row: Option<(String, Option<String>)> = sqlx::query_as(
                "SELECT content, mime_type FROM agent_skill_resources \
                 WHERE tenant_id = $1 AND skill_id = $2 AND filename = $3",
            )
            .bind(tenant)
            .bind(skill_id)
            .bind(&file.path)
            .fetch_optional(db)
            .await?;
            match row {
                Some((c, m)) => (
                    Some(c.into_bytes()),
                    m.unwrap_or_else(|| "text/plain".into()),
                    true,
                ),
                None => (None, String::new(), true),
            }
        }
        FileKind::Asset => {
            let row: Option<(String, String, Option<String>)> = sqlx::query_as(
                "SELECT content, encoding, mime_type FROM agent_skill_assets \
                 WHERE tenant_id = $1 AND skill_id = $2 AND filename = $3",
            )
            .bind(tenant)
            .bind(skill_id)
            .bind(&file.path)
            .fetch_optional(db)
            .await?;
            match row {
                Some((c, enc, m)) => {
                    let mime = m.unwrap_or_else(|| "application/octet-stream".into());
                    if enc.eq_ignore_ascii_case("base64") {
                        match base64::engine::general_purpose::STANDARD.decode(c.as_bytes()) {
                            Ok(b) => (Some(b), mime, false),
                            Err(_) => (None, mime, false),
                        }
                    } else {
                        (Some(c.into_bytes()), mime, true)
                    }
                }
                None => (None, String::new(), false),
            }
        }
    };
    let Some(bytes) = bytes else {
        return Err(ReadFailure::Mismatch(format!(
            "{} is in the manifest but not stored",
            file.path
        )));
    };
    if !file.matches(&bytes) {
        return Err(ReadFailure::Mismatch(format!(
            "{} does not have the manifest's digest and size",
            file.path
        )));
    }
    Ok(FileContent {
        bytes,
        mime_type: mime,
        is_text,
    })
}

/// Every file of `d` (SKILL.md first), each checked against its manifest
/// line: the complete bundle, or nothing.
pub async fn read_bundle(
    db: &PgPool,
    d: &Distributable,
) -> Result<Vec<(String, Vec<u8>)>, ReadFailure> {
    let mut out = Vec::with_capacity(d.entry.manifest.files.len());
    for file in &d.entry.manifest.files {
        out.push((file.path.clone(), read_file(db, d, file).await?.bytes));
    }
    Ok(out)
}

/// The standard bundle (`<name>/<path>` for SKILL.md and every file, sorted
/// by path, at one fixed time and mode, deflated): the admin export's layout
/// without its settings file. The same bytes for the same files.
pub fn zip_bundle(name: &str, files: &[(String, Vec<u8>)]) -> Result<Vec<u8>, String> {
    use std::io::Write;
    use zip::{ZipWriter, write::SimpleFileOptions};

    let mut entries: Vec<(String, &[u8])> = Vec::with_capacity(files.len());
    for (path, bytes) in files {
        if !skill_bundle::is_normal_path(path) {
            return Err(format!("unsafe bundle path: {path}"));
        }
        entries.push((format!("{name}/{path}"), bytes.as_slice()));
    }
    entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut buf);
        let opts = SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .last_modified_time(zip::DateTime::DEFAULT)
            .unix_permissions(0o644);
        for (path, bytes) in &entries {
            zip.start_file(path.as_str(), opts)
                .map_err(|e| e.to_string())?;
            zip.write_all(bytes).map_err(|e| e.to_string())?;
        }
        zip.finish().map_err(|e| e.to_string())?;
    }
    Ok(buf.into_inner())
}

/// Record a distribution of `skill` on the request's evidence
/// (`ai.brutor/skill-evidence/v1`, delivery mode and event `distribution`:
/// distributed, execution unobserved), with the AI System contract's
/// verdict, and refuse when the contract refuses the version
/// (`skill_contract::admit_delivery`).
pub async fn admit(
    state: &crate::services::SharedState,
    group_id: Option<&str>,
    skill: &AgentSkill,
) -> Result<crate::services::skill_contract::Conformance, crate::services::skill_contract::Refusal>
{
    use crate::services::skill_evidence::{delivery, event};
    Box::pin(crate::services::skill_contract::admit_delivery(
        state,
        &skill.tenant_id,
        group_id,
        skill,
        delivery::DISTRIBUTION,
        event::DISTRIBUTION,
    ))
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bundle_is_the_same_bytes_for_the_same_files_and_refuses_unsafe_paths() {
        let files = vec![
            ("scripts/run.py".to_string(), b"print(1)\n".to_vec()),
            ("SKILL.md".to_string(), b"---\n".to_vec()),
        ];
        let a = zip_bundle("golden-skill", &files).unwrap();
        let mut reversed = files.clone();
        reversed.reverse();
        assert_eq!(a, zip_bundle("golden-skill", &reversed).unwrap());
        let mut z = zip::ZipArchive::new(std::io::Cursor::new(a)).unwrap();
        let names: Vec<String> = (0..z.len())
            .map(|i| z.by_index(i).unwrap().name().unwrap().to_string())
            .collect();
        assert_eq!(
            names,
            ["golden-skill/SKILL.md", "golden-skill/scripts/run.py"]
        );
        assert!(zip_bundle("x", &[("../etc".into(), vec![])]).is_err());
    }
}
