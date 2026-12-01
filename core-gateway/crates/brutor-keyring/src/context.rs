// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The context a stored value is sealed with: the row it is stored in.
//!
//! Every stored secret is bound to its table, its column, its row's primary
//! key and, where the row has one, its tenant. The context is authenticated
//! by the envelope and never stored, so a value copied into another row,
//! another column or another tenant's row does not open: whoever can write
//! the database cannot move one tenant's credential to another.
//!
//! A secret inside a document the column holds (a JSON value, a YAML policy
//! bundle) is bound to its place in the document as well: its JSON Pointer
//! (`/0/api_key`, `/config/aws_secret_access_key`), so two secrets of one
//! document cannot be swapped either. A writer that moves a secret within
//! its document opens it at the old place and seals it for the new one.
//!
//! ```text
//! "brutor-row/v1" | len(table) table | len(column) column | len(key) key | tenant | path
//! tenant = len(tenant) tenant, or 0xFFFFFFFF for a row without one
//! path   = len(pointer) pointer, or 0xFFFFFFFF for a value that is the whole column
//! ```
//!
//! Each length is 4 bytes big-endian, so no two rows give the same bytes.
//! The Control Plane builds the same bytes (`app/services/keyring/context.py`);
//! the published vectors pin both.

/// The first part of every row context.
pub const ROW_DOMAIN: &[u8] = b"brutor-row/v1";
const ABSENT: u32 = u32::MAX;

/// The row a stored value is sealed for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row<'a> {
    pub table: &'a str,
    pub column: &'a str,
    /// The row's primary key, as text.
    pub key: &'a str,
    /// The row's tenant, for a table that has one.
    pub tenant: Option<&'a str>,
    /// Where the secret is inside the column's document (a JSON Pointer);
    /// `None` when the secret is the whole value.
    pub path: Option<&'a str>,
}

impl<'a> Row<'a> {
    pub fn new(table: &'a str, column: &'a str, key: &'a str, tenant: Option<&'a str>) -> Self {
        Self {
            table,
            column,
            key,
            tenant,
            path: None,
        }
    }

    /// The secret at `pointer` inside this row's column.
    pub fn at(self, pointer: &'a str) -> Self {
        Self {
            path: Some(pointer),
            ..self
        }
    }

    /// The context bytes of this row (and place).
    pub fn context(&self) -> Vec<u8> {
        field_context(self.table, self.column, self.key, self.tenant, self.path)
    }
}

/// The context bytes of a value that is the whole column of a row.
pub fn row_context(table: &str, column: &str, key: &str, tenant: Option<&str>) -> Vec<u8> {
    field_context(table, column, key, tenant, None)
}

/// The context bytes of a secret at `path` (a JSON Pointer) inside the
/// column of a row; `None` for the whole value.
pub fn field_context(
    table: &str,
    column: &str,
    key: &str,
    tenant: Option<&str>,
    path: Option<&str>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        ROW_DOMAIN.len() + 20 + table.len() + column.len() + key.len() + path.map_or(0, str::len),
    );
    out.extend_from_slice(ROW_DOMAIN);
    for part in [table, column, key] {
        out.extend_from_slice(&(part.len() as u32).to_be_bytes());
        out.extend_from_slice(part.as_bytes());
    }
    for optional in [tenant, path] {
        match optional {
            Some(t) => {
                out.extend_from_slice(&(t.len() as u32).to_be_bytes());
                out.extend_from_slice(t.as_bytes());
            }
            None => out.extend_from_slice(&ABSENT.to_be_bytes()),
        }
    }
    out
}

/// The JSON Pointer of `tokens` (object keys and array indexes), each
/// escaped (`~` as `~0`, `/` as `~1`).
pub fn json_pointer<'t>(tokens: impl IntoIterator<Item = &'t str>) -> String {
    let mut out = String::new();
    for t in tokens {
        out.push('/');
        out.push_str(&t.replace('~', "~0").replace('/', "~1"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_part_of_the_row_changes_the_context() {
        let base = row_context("t", "c", "1", Some("a"));
        for other in [
            row_context("u", "c", "1", Some("a")),
            row_context("t", "d", "1", Some("a")),
            row_context("t", "c", "2", Some("a")),
            row_context("t", "c", "1", Some("b")),
            row_context("t", "c", "1", None),
            row_context("t", "c", "1", Some("")),
        ] {
            assert_ne!(base, other);
        }
        // No shifting between parts.
        assert_ne!(
            row_context("ab", "c", "1", None),
            row_context("a", "bc", "1", None)
        );
        assert_ne!(
            row_context("t", "c", "1", None),
            row_context("t", "c", "1", Some(""))
        );
    }

    #[test]
    fn a_place_in_the_document_changes_the_context() {
        let whole = row_context("t", "c", "1", Some("a"));
        let row = Row::new("t", "c", "1", Some("a"));
        assert_eq!(row.context(), whole);
        let first = row.at("/0/api_key").context();
        let second = row.at("/1/api_key").context();
        assert_ne!(first, whole);
        assert_ne!(first, second);
        assert_ne!(row.at("").context(), whole);
        // A tenant cannot shift into the path.
        assert_ne!(
            field_context("t", "c", "1", None, Some("a")),
            field_context("t", "c", "1", Some("a"), None)
        );
    }

    #[test]
    fn a_pointer_escapes_its_tokens() {
        assert_eq!(json_pointer(["0", "api_key"]), "/0/api_key");
        assert_eq!(json_pointer(["a/b", "c~d"]), "/a~1b/c~0d");
        assert_eq!(json_pointer([]), "");
    }
}
