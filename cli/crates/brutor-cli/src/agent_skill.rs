// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The `brutor-cli` Agent Skill, as this binary ships it.
//!
//! The skill is `cli/skill/brutor-cli/` of the repository: a conformant
//! Agent Skill that teaches a coding agent this CLI's contract (JSON, exit
//! codes, the read-only profile), the safe workflow and the hard rules. Part
//! of it is generated from the command tree (`cargo xtask skill`), and its
//! sidecar carries the portable bundle digest of the other files. The
//! binary carries every file of it but the sidecar (an agent on a laptop
//! has no use for the product's settings, as with the Portal's local
//! install) so `brutor setup --agent-skill` installs exactly the committed
//! skill of the same commit, with no server.
//!
//! The tests hold [`FILES`] to the directory (a file added there and not
//! here fails), and the digest the sidecar states to the one these bytes
//! give.

use sha2::{Digest, Sha256};

use crate::bundle::LooseFile;

/// The skill's name.
pub const NAME: &str = "brutor-cli";

/// The skill's files, by their path in its directory; the sidecar is not
/// among them.
pub const FILES: &[(&str, &str)] = &[
    (
        "SKILL.md",
        include_str!("../../../skill/brutor-cli/SKILL.md"),
    ),
    (
        "references/commands.md",
        include_str!("../../../skill/brutor-cli/references/commands.md"),
    ),
    (
        "references/errors.md",
        include_str!("../../../skill/brutor-cli/references/errors.md"),
    ),
    (
        "references/recipes.md",
        include_str!("../../../skill/brutor-cli/references/recipes.md"),
    ),
];

/// The sidecar (`brutor.skill.yaml`): the version and the bundle digest.
pub const SIDECAR: &str = include_str!("../../../skill/brutor-cli/brutor.skill.yaml");

fn sidecar_value(key: &str) -> &'static str {
    SIDECAR
        .lines()
        .find_map(|l| l.strip_prefix(key))
        .map(|v| v.trim().trim_matches('"'))
        .unwrap_or_default()
}

/// The skill's version (the sidecar's `version`).
pub fn version() -> &'static str {
    sidecar_value("version:")
}

/// The skill's portable bundle digest, `sha256:<hex>`, as the sidecar
/// states it.
pub fn digest() -> &'static str {
    sidecar_value("bundle_digest:")
}

/// The portable bundle digest of [`FILES`]: `sha256:<hex>` of the listing
/// `brutor-skill-bundle 1`, then `<sha256> <length> <path>` per file sorted
/// bytewise by path (the control plane's format package's definition).
pub fn computed_digest() -> String {
    let mut rows: Vec<(&str, &str)> = FILES.to_vec();
    rows.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut listing = String::from("brutor-skill-bundle 1\n");
    for (path, text) in rows {
        listing.push_str(&format!(
            "{:x} {} {path}\n",
            Sha256::digest(text.as_bytes()),
            text.len()
        ));
    }
    format!("sha256:{:x}", Sha256::digest(listing.as_bytes()))
}

/// The files, for the safe unpack.
pub fn loose_files() -> Vec<LooseFile> {
    FILES
        .iter()
        .map(|(path, text)| LooseFile {
            path: (*path).to_owned(),
            bytes: text.as_bytes().to_vec(),
            executable: false,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn skill_dir() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../skill/brutor-cli")
    }

    fn files_of(dir: &Path, root: &Path, out: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                files_of(&p, root, out);
            } else {
                let rel = p.strip_prefix(root).unwrap();
                out.push(
                    rel.components()
                        .map(|c| c.as_os_str().to_string_lossy().into_owned())
                        .collect::<Vec<_>>()
                        .join("/"),
                );
            }
        }
    }

    #[test]
    fn every_file_of_the_skill_is_embedded() {
        let root = skill_dir();
        let mut on_disk = Vec::new();
        files_of(&root, &root, &mut on_disk);
        on_disk.retain(|p| p != "brutor.skill.yaml");
        on_disk.sort();
        let mut embedded: Vec<String> = FILES.iter().map(|(p, _)| (*p).to_owned()).collect();
        embedded.sort();
        assert_eq!(
            embedded, on_disk,
            "cli/skill/brutor-cli/ and agent_skill::FILES name different files"
        );
    }

    #[test]
    fn the_sidecar_states_the_digest_of_the_embedded_files() {
        assert!(digest().starts_with("sha256:"), "{SIDECAR}");
        assert_eq!(digest(), computed_digest());
    }

    #[test]
    fn the_skill_has_the_clis_version() {
        assert_eq!(version(), env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn the_skill_is_named_as_its_directory() {
        let (_, md) = FILES[0];
        assert!(md.starts_with(&format!("---\nname: \"{NAME}\"\n")), "{md}");
    }
}
