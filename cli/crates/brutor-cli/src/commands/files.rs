// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! What the assurance, evidence and report commands share: a server's
//! document passed through unaltered, a file written for a release record
//! (`-o FILE`), a period (`--period 168h`), and list pages.

use std::io::Write;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::error::{CliCode, CliError};
use crate::output::kinds::{Kind, KindEntry};
use crate::output::table::{Table, cell};
use crate::registry::{CommandError, Context};

/// The kinds of this module.
pub fn kinds() -> Vec<KindEntry> {
    vec![KindEntry::cli::<ExportedFile>(
        "A file a command wrote (`-o FILE`): what it holds, its size and SHA-256",
    )]
}

/// A file a command wrote.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ExportedFile {
    /// The path written.
    pub path: String,
    /// What it holds (`ai.brutor/evidence-bundle/v1`, `ai.brutor/ai-system-assurance-report`, ...).
    pub content: String,
    /// Its size in bytes.
    pub bytes: u64,
    /// The SHA-256 of its bytes, hex.
    pub sha256: String,
    /// Facts about the content the server stated (an id, a digest).
    pub facts: Map<String, Value>,
}

impl Kind for ExportedFile {
    const KIND: &'static str = "ExportedFile";
    fn table(doc: &Value, t: &mut Table) {
        t.field("written", cell(&doc["path"]));
        t.field("content", cell(&doc["content"]));
        t.field("sha256", cell(&doc["sha256"]));
        if let Some(facts) = doc["facts"].as_object() {
            for (k, v) in facts {
                t.field(k, cell(v));
            }
        }
    }
}

/// The JSON text of a document written to a file: pretty, one final newline.
pub fn file_text(value: &Value) -> Result<Vec<u8>, CliError> {
    let mut text = serde_json::to_vec_pretty(value)
        .map_err(|e| CliError::unexpected(format!("cannot serialise the document: {e}")))?;
    text.push(b'\n');
    Ok(text)
}

/// Write `value` to `-o`: a file, replaced atomically (a temporary file in
/// the same directory, then renamed, so a reader never sees half a bundle),
/// or with `-` stdout alone. Emits the [`ExportedFile`] for a file.
pub fn export(
    ctx: &mut Context<'_>,
    target: &str,
    content: &str,
    value: &Value,
    facts: Map<String, Value>,
) -> Result<(), CommandError> {
    let text = file_text(value)?;
    export_bytes(ctx, target, content, &text, facts)
}

/// Write `bytes` to `-o` as [`export`] writes a document: a file replaced
/// atomically, or with `-` stdout alone.
pub fn export_bytes(
    ctx: &mut Context<'_>,
    target: &str,
    content: &str,
    bytes: &[u8],
    facts: Map<String, Value>,
) -> Result<(), CommandError> {
    if target == "-" {
        ctx.flush();
        ctx.out.write_all(bytes)?;
        return Ok(());
    }
    let path = PathBuf::from(target);
    write_atomically(&path, bytes)?;
    ctx.emit(&ExportedFile {
        path: target.to_owned(),
        content: content.to_owned(),
        bytes: bytes.len() as u64,
        sha256: sha256_hex(bytes),
        facts,
    })
}

/// The SHA-256 of `bytes`, lower-case hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Write `bytes` to `path` through a temporary file beside it.
pub fn write_atomically(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let fail = |e: std::io::Error| {
        CliError::new(
            CliCode::OutputFailed,
            format!("cannot write {}: {e}", path.display()),
        )
    };
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(fail)?;
    tmp.write_all(bytes).map_err(fail)?;
    tmp.as_file().sync_all().map_err(fail)?;
    tmp.persist(path).map_err(|e| fail(e.error))?;
    Ok(())
}

/// Read a JSON file a person names (`-` is stdin is not offered: evidence is a file).
pub fn read_json(path: &str) -> Result<Value, CliError> {
    let text = std::fs::read(path).map_err(|e| {
        CliError::new(CliCode::InvalidFile, format!("cannot read {path}: {e}"))
            .with_detail("path", path)
    })?;
    serde_json::from_slice(&text).map_err(|e| {
        CliError::new(CliCode::InvalidFile, format!("{path} is not JSON: {e}"))
            .with_detail("path", path)
    })
}

/// A period: whole hours, written `168h`, `7d` or `168` (hours), 1 to 8760.
pub fn period_hours(text: &str) -> Result<u32, String> {
    let t = text.trim();
    let (digits, unit) = match t.char_indices().last() {
        Some((i, 'h')) => (&t[..i], 1),
        Some((i, 'd')) => (&t[..i], 24),
        _ => (t, 1),
    };
    let n: u32 = digits
        .parse()
        .map_err(|_| format!("{text:?} is not a period: write hours or days, as 168h or 7d"))?;
    let hours = n
        .checked_mul(unit)
        .filter(|h| (1..=8760).contains(h))
        .ok_or_else(|| format!("{text:?}: a period is 1h to 8760h (365d)"))?;
    Ok(hours)
}

/// A kind whose body is a server's document, passed through unaltered
/// under `apiVersion` and `kind` (a report, a certificate, a snapshot): its
/// members are the server's, as the API document describes them, and the
/// CLI adds none.
#[macro_export]
macro_rules! server_document {
    ($(#[$doc:meta])* $name:ident, $kind:literal, |$d:ident, $t:ident| $table:block) => {
        $(#[$doc])*
        #[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
        pub struct $name {
            /// The document's members, as the server sent them.
            #[serde(flatten)]
            pub members: serde_json::Map<String, serde_json::Value>,
        }

        impl $crate::output::kinds::Kind for $name {
            const KIND: &'static str = $kind;
            fn table($d: &serde_json::Value, $t: &mut $crate::output::table::Table) $table
        }
    };
}

/// An item of a list as the server sent it: its members, with the list's
/// kind and table columns.
#[macro_export]
macro_rules! server_item {
    ($(#[$doc:meta])* $name:ident, $kind:literal, [$(($h:literal, $f:literal)),* $(,)?]) => {
        $(#[$doc])*
        #[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
        pub struct $name {
            /// The item's members, as the server sent them.
            #[serde(flatten)]
            pub members: serde_json::Map<String, serde_json::Value>,
        }

        impl $crate::output::kinds::ListItem for $name {
            const LIST_KIND: &'static str = $kind;
            const COLUMNS: &'static [(&'static str, &'static str)] = &[$(($h, $f)),*];
        }

        impl $name {
            /// The item, from a generated API value.
            pub fn of<T: serde::Serialize>(v: &T, what: &str) -> Result<Self, $crate::error::CliError> {
                Ok(Self { members: $crate::commands::files::members($crate::commands::files::to_value(v)?, what)? })
            }
        }
    };
}

/// The server's document as members, refusing anything but an object.
pub fn members(value: Value, what: &str) -> Result<Map<String, Value>, CliError> {
    match value {
        Value::Object(m) => Ok(m),
        _ => Err(CliError::new(
            CliCode::InvalidResponse,
            format!("the server's {what} is not a JSON object"),
        )),
    }
}

/// The serialised form of a generated API value.
pub fn to_value<T: Serialize>(v: &T) -> Result<Value, CliError> {
    serde_json::to_value(v)
        .map_err(|e| CliError::unexpected(format!("cannot serialise the server's answer: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn periods() {
        assert_eq!(period_hours("168h"), Ok(168));
        assert_eq!(period_hours("7d"), Ok(168));
        assert_eq!(period_hours("24"), Ok(24));
        assert_eq!(period_hours("365d"), Ok(8760));
        for bad in ["0h", "366d", "h", "1.5h", "-1", "1w", ""] {
            assert!(period_hours(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_atomic_write_replaces_the_file_whole() {
        let dir = tempfile::tempdir().map_err(|e| e.to_string());
        let Ok(dir) = dir else { return };
        let p = dir.path().join("b.json");
        assert!(write_atomically(&p, b"one").is_ok());
        assert!(write_atomically(&p, b"two").is_ok());
        assert_eq!(std::fs::read(&p).ok().as_deref(), Some(&b"two"[..]));
    }
}
