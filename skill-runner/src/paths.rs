// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The one normal form of a skill file's path, which the runner re-checks.
//!
//! A skill file's name is its path inside the skill's folder
//! (`scripts/run.py`, `references/policy.md`). The Control Plane stores every
//! path in this form; the runner refuses a request (and a manifest) holding
//! any other, before it writes anything:
//!
//! * Unicode NFC, `/` between folders; no empty, `.` or `..` segment; no
//!   leading or trailing `/`.
//! * No backslash, no `< > : " | ? *` (which also rules out a drive letter),
//!   no control character (C0, DEL, C1).
//! * Each segment at most 255 bytes of UTF-8; the whole path at most 255
//!   characters; not `SKILL.md` (in any case) at the root.
//! * Within one request, no two paths equal once case is folded, no path that
//!   is a folder of another, and a folder spelt one way.
//!
//! Case is folded with Unicode full case folding, as the Control Plane's
//! `str.casefold()` does, so both sides see the same collisions.

use unicode_normalization::is_nfc;

/// Longest path, in characters.
pub const MAX_PATH_CHARS: usize = 255;
/// Longest segment, in bytes of UTF-8.
pub const MAX_SEGMENT_BYTES: usize = 255;

const FORBIDDEN: &[char] = &['<', '>', ':', '"', '|', '?', '*', '\\'];

/// Why a path is refused: a short code (the `reason` of the refusal) and a
/// sentence for people.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathRefusal {
    pub reason: &'static str,
    pub message: String,
}

impl PathRefusal {
    fn new(reason: &'static str, message: impl Into<String>) -> Self {
        Self {
            reason,
            message: message.into(),
        }
    }
}

fn is_control(c: char) -> bool {
    let code = c as u32;
    code < 0x20 || code == 0x7F || (0x80..=0x9F).contains(&code)
}

/// Unicode full case folding (the Control Plane's `str.casefold()`).
pub fn casefold(s: &str) -> String {
    caseless::default_case_fold_str(s)
}

/// Is `path` in the normal form? `Err` says why not.
pub fn check(path: &str) -> Result<(), PathRefusal> {
    if path.is_empty() {
        return Err(PathRefusal::new("empty", "a file path is required"));
    }
    if let Some(c) = path.chars().find(|c| is_control(*c)) {
        return Err(PathRefusal::new(
            "control_character",
            format!("the path holds the control character U+{:04X}", c as u32),
        ));
    }
    if let Some(c) = path.chars().find(|c| FORBIDDEN.contains(c)) {
        return Err(PathRefusal::new(
            "forbidden_character",
            format!("the path holds {c:?}; a path uses '/' between folders"),
        ));
    }
    if !is_nfc(path) {
        return Err(PathRefusal::new(
            "not_nfc",
            "the path is not in Unicode normal form C",
        ));
    }
    if path.starts_with('/') {
        return Err(PathRefusal::new("absolute", "the path is absolute"));
    }
    if path.ends_with('/') {
        return Err(PathRefusal::new(
            "folder",
            "the path names a folder, not a file",
        ));
    }
    for segment in path.split('/') {
        match segment {
            "" => return Err(PathRefusal::new("empty_segment", "the path has '//'")),
            "." => {
                return Err(PathRefusal::new(
                    "dot_segment",
                    "the path has a '.' segment",
                ));
            }
            ".." => {
                return Err(PathRefusal::new(
                    "parent_segment",
                    "the path leaves the skill's folder ('..')",
                ));
            }
            s if s.len() > MAX_SEGMENT_BYTES => {
                return Err(PathRefusal::new(
                    "segment_too_long",
                    format!("a name in the path is longer than {MAX_SEGMENT_BYTES} bytes"),
                ));
            }
            _ => {}
        }
    }
    if path.chars().count() > MAX_PATH_CHARS {
        return Err(PathRefusal::new(
            "too_long",
            format!("the path is longer than {MAX_PATH_CHARS} characters"),
        ));
    }
    if casefold(path) == "skill.md" {
        return Err(PathRefusal::new(
            "reserved",
            "SKILL.md is the skill's own file",
        ));
    }
    Ok(())
}

/// The first collision among `paths` (each already in normal form): the path
/// that collides and why. Two paths equal once case is folded, one path that
/// is a folder of another, or a folder spelt two ways.
pub fn first_collision<'a>(paths: &[&'a str]) -> Option<(&'a str, PathRefusal)> {
    let folded: Vec<String> = paths.iter().map(|p| casefold(p)).collect();
    for (i, path) in paths.iter().enumerate() {
        let mine: Vec<&str> = path.split('/').collect();
        for (j, other) in paths.iter().enumerate().take(i) {
            if folded[i] == folded[j] {
                return Some((
                    path,
                    PathRefusal::new(
                        "duplicate",
                        format!("the path is already a file of the skill ({other:?})"),
                    ),
                ));
            }
            if folded[i].starts_with(&format!("{}/", folded[j]))
                || folded[j].starts_with(&format!("{}/", folded[i]))
            {
                return Some((
                    path,
                    PathRefusal::new(
                        "folder_of_another",
                        format!(
                            "the path and {other:?} cannot both exist: one would be the other's folder"
                        ),
                    ),
                ));
            }
            let theirs: Vec<&str> = other.split('/').collect();
            for (a, b) in mine[..mine.len() - 1]
                .iter()
                .zip(theirs[..theirs.len() - 1].iter())
            {
                if a != b && casefold(a) == casefold(b) {
                    return Some((
                        path,
                        PathRefusal::new(
                            "folder_spelling",
                            format!("the folder {a:?} is spelt {b:?} in {other:?}"),
                        ),
                    ));
                }
                if a != b {
                    break;
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_paths_pass() {
        for p in [
            "run.py",
            "scripts/run.py",
            "references/deep/policy.md",
            "assets/logo with space.txt",
            "données/é.txt",
            "a.b/c..d",
            "SKILL.md.bak",
            "docs/SKILL.md",
        ] {
            assert_eq!(check(p), Ok(()), "{p}");
        }
    }

    #[test]
    fn every_way_out_of_the_normal_form_is_refused() {
        let long_segment = "a".repeat(256);
        let long_path = format!("{}/{}", "a".repeat(200), "b".repeat(60));
        let cases: &[(&str, &str)] = &[
            ("", "empty"),
            ("/etc/passwd", "absolute"),
            ("scripts/", "folder"),
            ("a//b", "empty_segment"),
            ("./a", "dot_segment"),
            ("a/./b", "dot_segment"),
            ("../a", "parent_segment"),
            ("a/../../b", "parent_segment"),
            ("a\\b", "forbidden_character"),
            ("C:/x", "forbidden_character"),
            ("a<b", "forbidden_character"),
            ("a|b", "forbidden_character"),
            ("a?b", "forbidden_character"),
            ("a*b", "forbidden_character"),
            ("a\"b", "forbidden_character"),
            ("a\nb", "control_character"),
            ("a\u{0}b", "control_character"),
            ("a\u{7f}b", "control_character"),
            ("a\u{85}b", "control_character"),
            ("e\u{301}.txt", "not_nfc"),
            (&long_segment, "segment_too_long"),
            (&long_path, "too_long"),
            ("SKILL.md", "reserved"),
            ("skill.MD", "reserved"),
        ];
        for (p, reason) in cases {
            let got = check(p).expect_err(p);
            assert_eq!(got.reason, *reason, "{p:?}: {}", got.message);
        }
        // 255 characters of two-byte letters: 510 bytes, still one path.
        let wide = format!("{}/{}", "é".repeat(127), "é".repeat(127));
        assert_eq!(wide.chars().count(), 255);
        assert_eq!(check(&wide), Ok(()));
    }

    #[test]
    fn collisions_are_found_as_the_control_plane_finds_them() {
        assert_eq!(first_collision(&["a.py", "b.py", "x/y.md"]), None);
        let (p, r) = first_collision(&["Data.json", "data.JSON"]).unwrap();
        assert_eq!((p, r.reason), ("data.JSON", "duplicate"));
        // Full case folding: "ß" folds to "ss", as Python's casefold does.
        let (_, r) = first_collision(&["straße.txt", "STRASSE.txt"]).unwrap();
        assert_eq!(r.reason, "duplicate");
        let (_, r) = first_collision(&["lib", "lib/util.py"]).unwrap();
        assert_eq!(r.reason, "folder_of_another");
        let (_, r) = first_collision(&["LIB/a.py", "lib/b.py"]).unwrap();
        assert_eq!(r.reason, "folder_spelling");
        // Same folder spelt the same way: fine.
        assert_eq!(first_collision(&["lib/a.py", "lib/b.py"]), None);
    }
}
