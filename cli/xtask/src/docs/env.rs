// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The CLI's environment-variable registry (`REGISTRY` in
//! `crates/brutor-cli/src/env_vars.rs`), read from its source with a Rust
//! parser: the generator does not build the CLI (it must run when the CLI
//! does not compile, to regenerate what it needs), and a regular expression
//! would miss a string continued over lines. Anything but literal entries
//! is refused, so a registry the reader cannot follow fails the generator
//! instead of a variable going missing from the docs.

use syn::{Expr, Item, Lit, Member};

/// A variable `brutor` reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvVar {
    pub name: String,
    /// `Brutor`, or `Standard` for a convention other software shares.
    pub definer: String,
    pub secret: bool,
    pub description: String,
    pub example: String,
}

/// The entries of `static REGISTRY: &[EnvVar] = &[...]` in `source`.
pub fn registry(source: &str) -> Result<Vec<EnvVar>, String> {
    let file = syn::parse_file(source).map_err(|e| format!("not Rust: {e}"))?;
    let expr = file
        .items
        .iter()
        .find_map(|item| match item {
            Item::Static(s) if s.ident == "REGISTRY" => Some(&*s.expr),
            _ => None,
        })
        .ok_or("no `static REGISTRY`")?;
    let Expr::Reference(reference) = expr else {
        return Err("`REGISTRY` is not `&[...]`".to_owned());
    };
    let Expr::Array(array) = &*reference.expr else {
        return Err("`REGISTRY` is not `&[...]`".to_owned());
    };
    array
        .elems
        .iter()
        .enumerate()
        .map(|(i, e)| entry(e).map_err(|m| format!("REGISTRY entry {}: {m}", i + 1)))
        .collect()
}

fn entry(expr: &Expr) -> Result<EnvVar, String> {
    let Expr::Struct(s) = expr else {
        return Err("not an `EnvVar { ... }` literal".to_owned());
    };
    if s.rest.is_some() {
        return Err("`..` is not read: write every field".to_owned());
    }
    let (mut name, mut definer, mut secret, mut description, mut example) =
        (None, None, None, None, None);
    for field in &s.fields {
        let Member::Named(ident) = &field.member else {
            return Err("a field without a name".to_owned());
        };
        let key = ident.to_string();
        match key.as_str() {
            "name" => name = Some(string(&field.expr, &key)?),
            "description" => description = Some(string(&field.expr, &key)?),
            "example" => example = Some(string(&field.expr, &key)?),
            "secret" => match &field.expr {
                Expr::Lit(l) => match &l.lit {
                    Lit::Bool(b) => secret = Some(b.value),
                    _ => return Err("`secret` is not `true` or `false`".to_owned()),
                },
                _ => return Err("`secret` is not `true` or `false`".to_owned()),
            },
            "definer" => match &field.expr {
                Expr::Path(p) => {
                    definer = p.path.segments.last().map(|s| s.ident.to_string());
                }
                _ => return Err("`definer` is not a `Definer::...` path".to_owned()),
            },
            other => return Err(format!("the field `{other}` is not one the docs know")),
        }
    }
    let missing = |what: &str| format!("no `{what}`");
    Ok(EnvVar {
        name: name.ok_or_else(|| missing("name"))?,
        definer: definer.ok_or_else(|| missing("definer"))?,
        secret: secret.ok_or_else(|| missing("secret"))?,
        description: description.ok_or_else(|| missing("description"))?,
        example: example.ok_or_else(|| missing("example"))?,
    })
}

fn string(expr: &Expr, key: &str) -> Result<String, String> {
    match expr {
        Expr::Lit(l) => match &l.lit {
            Lit::Str(s) => Ok(s.value()),
            _ => Err(format!("`{key}` is not a string literal")),
        },
        _ => Err(format!("`{key}` is not a string literal")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_literal_entries() -> Result<(), String> {
        let vars = registry(
            r#"
            pub static REGISTRY: &[EnvVar] = &[
                EnvVar {
                    name: "BRUTOR_X",
                    definer: Definer::Brutor,
                    secret: true,
                    description: "One, \
                                  two.",
                    example: "<x>",
                },
            ];
            "#,
        )?;
        assert_eq!(vars.len(), 1);
        assert_eq!(vars[0].description, "One, two.");
        assert_eq!(vars[0].definer, "Brutor");
        assert!(vars[0].secret);
        Ok(())
    }

    #[test]
    fn refuses_what_it_cannot_follow() {
        let refused = |src: &str| registry(src).is_err();
        assert!(refused("static OTHER: u8 = 1;"));
        assert!(refused(
            r#"static REGISTRY: &[EnvVar] = &[EnvVar { name: NAME, definer: Definer::Brutor, secret: false, description: "d", example: "e" }];"#
        ));
        assert!(refused(
            r#"static REGISTRY: &[EnvVar] = &[EnvVar { name: "A", definer: Definer::Brutor, secret: false, description: "d", example: "e", since: "1" }];"#
        ));
        assert!(refused(
            r#"static REGISTRY: &[EnvVar] = &[EnvVar { name: "A", definer: Definer::Brutor, secret: false, description: "d" }];"#
        ));
    }
}
