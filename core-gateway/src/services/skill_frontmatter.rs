// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The frontmatter of a version's canonical SKILL.md, as a JSON object.
//!
//! The control plane stores one rendering of every SKILL.md
//! (`agent_skills.skill_md`, `app/services/agent_skill_format/skill_md.py`):
//!
//! ```text
//! ---
//! name: "<name>"
//! description: "<description>"
//! license: "<license>"                when set
//! compatibility: "<compatibility>"    when set
//! metadata:                           when it has an entry
//!   "<key>": "<value>"                  one per entry, keys sorted by code point
//! allowed-tools: "<allowed-tools>"    when set
//! ---
//! <body>
//! ```
//!
//! every value a YAML double-quoted scalar in which only `\\`, `\"`, `\n`,
//! `\t` and `\x2D` (the third hyphen of a run of three) are escapes. This
//! reader accepts exactly that grammar and nothing else, so the object it
//! returns is the frontmatter verbatim (the MCP Skills extension's
//! `Skill.frontmatter`: "identical in content to the frontmatter of the
//! SKILL.md it describes"), and a host that parses the same bytes as YAML
//! gets the same fields. Anything else is refused: such a version is not
//! distributed.

use serde_json::{Map, Value};

/// The frontmatter's delimiter line.
const DELIMITER: &str = "---";

/// The scalar fields after `description`, in the renderer's order, with
/// `metadata` (a mapping) between `compatibility` and `allowed-tools`.
const OPTIONAL_BEFORE_METADATA: [&str; 2] = ["license", "compatibility"];
const AFTER_METADATA: &str = "allowed-tools";

/// Unquote one YAML double-quoted scalar the renderer wrote. `None` for
/// anything the renderer does not write.
fn unquote(s: &str) -> Option<String> {
    let inner = s.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return None,
            '\\' => match chars.next()? {
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'x' => {
                    let hi = chars.next()?;
                    let lo = chars.next()?;
                    if (hi, lo) != ('2', 'D') {
                        return None;
                    }
                    out.push('-');
                }
                _ => return None,
            },
            c if c.is_control() => return None,
            c => out.push(c),
        }
    }
    Some(out)
}

/// `key: "<value>"` with `key` the expected field.
fn scalar_line<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.strip_prefix(key)?.strip_prefix(": ")
}

/// The frontmatter of a canonical SKILL.md as a JSON object (`name`,
/// `description` and every other field the version has). `Err` with the
/// reason for text the canonical renderer does not write.
pub fn parse(skill_md: &str) -> Result<Map<String, Value>, String> {
    let mut lines = skill_md.split('\n');
    if lines.next() != Some(DELIMITER) {
        return Err("the SKILL.md does not start with its frontmatter".into());
    }
    let mut fields = Map::new();
    let take =
        |fields: &mut Map<String, Value>, line: Option<&str>, key: &str| -> Result<(), String> {
            let value = line
                .and_then(|l| scalar_line(l, key))
                .and_then(unquote)
                .ok_or_else(|| format!("the frontmatter's '{key}' is not in its canonical form"))?;
            fields.insert(key.to_string(), Value::String(value));
            Ok(())
        };
    take(&mut fields, lines.next(), "name")?;
    take(&mut fields, lines.next(), "description")?;
    let mut line = lines.next();
    for key in OPTIONAL_BEFORE_METADATA {
        if line.is_some_and(|l| l.starts_with(&format!("{key}: "))) {
            take(&mut fields, line, key)?;
            line = lines.next();
        }
    }
    if line == Some("metadata:") {
        let mut metadata = Map::new();
        let mut last: Option<String> = None;
        line = lines.next();
        while let Some(entry) = line.and_then(|l| l.strip_prefix("  ")) {
            let (k, v) = split_entry(entry)
                .ok_or_else(|| "a 'metadata' entry is not in its canonical form".to_string())?;
            // Keys sorted by code point, each once.
            if last.as_deref().is_some_and(|prev| prev >= k.as_str()) {
                return Err("the 'metadata' keys are not in their canonical order".into());
            }
            last = Some(k.clone());
            metadata.insert(k, Value::String(v));
            line = lines.next();
        }
        if metadata.is_empty() {
            return Err("an empty 'metadata' is not written".into());
        }
        fields.insert("metadata".into(), Value::Object(metadata));
    }
    if line.is_some_and(|l| l.starts_with(&format!("{AFTER_METADATA}: "))) {
        take(&mut fields, line, AFTER_METADATA)?;
        line = lines.next();
    }
    if line != Some(DELIMITER) {
        return Err("the frontmatter has a line the canonical form does not".into());
    }
    // The body follows the closing line; the closing line ends with a line
    // feed (an empty body is the empty string after it).
    if lines.next().is_none() {
        return Err("the frontmatter's closing line does not end".into());
    }
    Ok(fields)
}

/// `"<key>": "<value>"`: a quoted key holds no unescaped quote, so the first
/// `": "` after an even run of characters ends it.
fn split_entry(entry: &str) -> Option<(String, String)> {
    let mut escaped = false;
    for (i, c) in entry.char_indices().skip(1) {
        match c {
            '\\' if !escaped => escaped = true,
            '"' if !escaped => {
                let (key, rest) = entry.split_at(i + 1);
                let value = rest.strip_prefix(": ")?;
                return Some((unquote(key)?, unquote(value)?));
            }
            _ => escaped = false,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn every_field_the_renderer_writes_is_read_verbatim() {
        let md = "---\nname: \"pdf-tools\"\ndescription: \"Fill \\\"forms\\\"\\nand\\tmore: a--\\x2D\"\n\
                  license: \"Apache-2.0\"\ncompatibility: \"python>=3.11\"\nmetadata:\n  \"author\": \"x\"\n  \
                  \"z\": \"y\"\nallowed-tools: \"Bash(git:*) Read\"\n---\n# Body\n";
        let fm = parse(md).expect("canonical");
        assert_eq!(
            Value::Object(fm),
            json!({
                "name": "pdf-tools",
                "description": "Fill \"forms\"\nand\tmore: a---",
                "license": "Apache-2.0",
                "compatibility": "python>=3.11",
                "metadata": {"author": "x", "z": "y"},
                "allowed-tools": "Bash(git:*) Read",
            })
        );
    }

    #[test]
    fn the_two_required_fields_alone() {
        let fm = parse("---\nname: \"a\"\ndescription: \"b\"\n---\n").expect("canonical");
        assert_eq!(Value::Object(fm), json!({"name": "a", "description": "b"}));
    }

    #[test]
    fn text_the_renderer_does_not_write_is_refused() {
        for md in [
            "name: \"a\"\n",
            "---\nname: a\ndescription: \"b\"\n---\n",
            "---\ndescription: \"b\"\nname: \"a\"\n---\n",
            "---\nname: \"a\"\ndescription: \"b\"\nversion: \"1\"\n---\n",
            "---\nname: \"a\"\ndescription: \"b\\u0041\"\n---\n",
            "---\nname: \"a\"\ndescription: \"b\"q\"\n---\n",
            "---\nname: \"a\"\ndescription: \"b\"\nallowed-tools: \"x\"\nlicense: \"y\"\n---\n",
            "---\nname: \"a\"\ndescription: \"b\"\nmetadata:\n  \"z\": \"1\"\n  \"a\": \"2\"\n---\n",
            "---\nname: \"a\"\ndescription: \"b\"\nmetadata:\n---\n",
            "---\nname: \"a\"\ndescription: \"b\"\n---",
        ] {
            assert!(parse(md).is_err(), "{md:?}");
        }
    }
}
