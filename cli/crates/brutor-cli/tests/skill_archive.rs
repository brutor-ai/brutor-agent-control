// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The safe-archive checks `brutor skills validate` and `import` run before
//! a zip leaves the machine, against adversarial archives (zip slip,
//! symbolic links, oversize, zip bombs with forged sizes, damaged members,
//! collisions), and deterministic packing of a skill directory.

use std::io::Write;

use brutor_cli::skill_archive::{ArchiveLimits, check_zip, pack_dir};
use zip::write::SimpleFileOptions;

enum E<'a> {
    File(&'a str, &'a [u8]),
    Dir(&'a str),
    Link(&'a str, &'a str),
    Encrypted(&'a str, &'a [u8]),
    Stored(&'a str, &'a [u8]),
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn zip_of(entries: &[E<'_>]) -> Vec<u8> {
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut z = zip::ZipWriter::new(&mut buf);
        let opts = SimpleFileOptions::default();
        for e in entries {
            match e {
                E::File(name, data) => {
                    z.start_file(*name, opts).unwrap();
                    z.write_all(data).unwrap();
                }
                E::Dir(name) => z.add_directory(*name, opts).unwrap(),
                E::Link(name, target) => z.add_symlink(*name, *target, opts).unwrap(),
                E::Stored(name, data) => {
                    z.start_file(
                        *name,
                        opts.compression_method(zip::CompressionMethod::Stored),
                    )
                    .unwrap();
                    z.write_all(data).unwrap();
                }
                E::Encrypted(name, data) => {
                    z.start_file(
                        *name,
                        opts.compression_method(zip::CompressionMethod::Stored),
                    )
                    .unwrap();
                    z.write_all(data).unwrap();
                }
            }
        }
        z.finish().unwrap();
    }
    let mut bytes = buf.into_inner();
    for e in entries {
        if let E::Encrypted(name, _) = e {
            patch_entry(&mut bytes, name.as_bytes(), |b, central| {
                // general purpose bit 0: encrypted
                b[if central { 8 } else { 6 }] |= 0x1;
            });
        }
    }
    bytes
}

/// Apply `f` to the local header and the central directory header of the
/// entry `name` (the flag is true for the central one).
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn patch_entry(bytes: &mut [u8], name: &[u8], f: impl Fn(&mut [u8], bool)) {
    let mut i = 0;
    while i + 46 <= bytes.len() {
        match bytes[i..i + 4] {
            [0x50, 0x4b, 0x03, 0x04] if bytes[i + 30..].starts_with(name) => {
                f(&mut bytes[i..], false)
            }
            [0x50, 0x4b, 0x01, 0x02] if bytes[i + 46..].starts_with(name) => {
                f(&mut bytes[i..], true)
            }
            _ => {}
        }
        i += 1;
    }
}

const MD: &[u8] = b"---\nname: \"s\"\ndescription: \"d\"\n---\nbody\n";

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn rule_of(entries: &[E<'_>]) -> &'static str {
    rule_with(&zip_of(entries), &ArchiveLimits::PRODUCT)
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn rule_with(bytes: &[u8], limits: &ArchiveLimits) -> &'static str {
    check_zip(bytes, limits).unwrap_err().rule
}

#[test]
fn a_root_skill_and_a_folder_skill_pass() {
    let root = check_zip(
        &zip_of(&[E::File("SKILL.md", MD), E::File("scripts/run.py", b"x")]),
        &ArchiveLimits::PRODUCT,
    )
    .unwrap();
    assert_eq!(root.skills, [""]);
    assert_eq!(root.files, 2);
    let folders = check_zip(
        &zip_of(&[
            E::File("b/SKILL.md", MD),
            E::File("a/SKILL.md", MD),
            E::File("__MACOSX/a/._SKILL.md", b"x"),
            E::File("loose.txt", b"x"),
        ]),
        &ArchiveLimits::PRODUCT,
    )
    .unwrap();
    assert_eq!(folders.skills, ["a", "b"]);
}

#[test]
fn zip_slip_is_refused() {
    for name in [
        "../evil.sh",
        "a/../../evil.sh",
        "/etc/passwd",
        "a\\..\\evil",
        "C:/evil",
        "a/./b",
        "a//b",
    ] {
        assert_eq!(
            rule_of(&[E::File("SKILL.md", MD), E::File(name, b"x")]),
            "archive.path",
            "{name}"
        );
    }
}

#[test]
fn symbolic_links_and_encrypted_entries_are_refused() {
    assert_eq!(
        rule_of(&[E::File("SKILL.md", MD), E::Link("link", "/etc/passwd")]),
        "archive.entry_type"
    );
    assert_eq!(
        rule_of(&[E::File("SKILL.md", MD), E::Encrypted("secret.txt", b"x")]),
        "archive.encrypted"
    );
}

#[test]
fn not_a_zip_is_refused() {
    assert_eq!(
        rule_with(b"not a zip at all", &ArchiveLimits::PRODUCT),
        "archive.invalid"
    );
}

#[test]
fn case_collisions_in_a_skill_are_refused() {
    assert_eq!(
        rule_of(&[
            E::File("SKILL.md", MD),
            E::File("Notes.md", b"a"),
            E::File("notes.md", b"b")
        ]),
        "archive.path_collision"
    );
}

#[test]
fn the_products_limits_hold() {
    let small = ArchiveLimits {
        archive_bytes: 10_000,
        archive_entries: 6,
        archive_skills: 2,
        skill_files: 3,
        skill_bytes: 2_000,
        file_bytes: 1_000,
        path_segments: 3,
    };
    let big = vec![b'a'; 1_500];
    let fits = vec![b'a'; 900];
    assert_eq!(
        rule_with(
            &zip_of(&[E::File("SKILL.md", MD), E::File("big.bin", &big)]),
            &small
        ),
        "archive.file_too_large"
    );
    assert_eq!(
        rule_with(
            &zip_of(&[
                E::File("SKILL.md", MD),
                E::File("a.bin", &fits),
                E::File("b.bin", &fits),
                E::File("brutor.skill.yaml", &fits)
            ]),
            &small
        ),
        "archive.skill_too_large"
    );
    // SKILL.md and brutor.skill.yaml count once: three files is the limit.
    assert!(
        check_zip(
            &zip_of(&[
                E::File("SKILL.md", MD),
                E::File("brutor.skill.yaml", b"v"),
                E::File("a", b"a"),
                E::File("b", b"b")
            ]),
            &small
        )
        .is_ok()
    );
    assert_eq!(
        rule_with(
            &zip_of(&[
                E::File("SKILL.md", MD),
                E::File("a", b"a"),
                E::File("b", b"b"),
                E::File("c", b"c")
            ]),
            &small
        ),
        "archive.too_many_files"
    );
    assert_eq!(
        rule_with(
            &zip_of(&[E::File("SKILL.md", MD), E::File("a/b/c/d.md", b"x")]),
            &small
        ),
        "archive.path"
    );
    let entries: Vec<String> = (0..7).map(|i| format!("d{i}/")).collect();
    let mut many: Vec<E<'_>> = vec![E::File("SKILL.md", MD)];
    many.extend(entries.iter().map(|d| E::Dir(d)));
    assert_eq!(
        rule_with(&zip_of(&many), &small),
        "archive.too_many_entries"
    );
    assert_eq!(
        rule_with(
            &zip_of(&[
                E::File("a/SKILL.md", MD),
                E::File("b/SKILL.md", MD),
                E::File("c/SKILL.md", MD)
            ]),
            &small
        ),
        "archive.too_many_skills"
    );
    let tiny = ArchiveLimits {
        archive_bytes: 100,
        ..small
    };
    assert_eq!(
        rule_with(&zip_of(&[E::File("SKILL.md", MD)]), &tiny),
        "archive.too_large"
    );
}

/// A zip bomb: the declared sizes are forged small, the data inflates far
/// past them. Decompressing it counts the bytes, not the declaration.
#[test]
fn a_zip_bomb_with_a_forged_size_is_refused() {
    let big = vec![b'a'; 5_000_000];
    let mut bytes = zip_of(&[E::File("SKILL.md", MD), E::File("bomb.txt", &big)]);
    assert!(bytes.len() < 100_000, "the bomb compresses well");
    forge_uncompressed_size(&mut bytes, b"bomb.txt", 10);
    assert_eq!(
        rule_with(&bytes, &ArchiveLimits::PRODUCT),
        "archive.member_corrupt"
    );
}

#[test]
fn a_damaged_member_is_refused() {
    let mut bytes = zip_of(&[E::File("SKILL.md", MD), E::Stored("notes.md", b"body")]);
    let pos = bytes.windows(4).position(|w| w == b"body").unwrap();
    bytes[pos] ^= 0xff;
    let rule = rule_with(&bytes, &ArchiveLimits::PRODUCT);
    assert!(
        matches!(rule, "archive.member_corrupt" | "archive.invalid"),
        "{rule}"
    );
}

/// Rewrite the uncompressed-size fields of the entry `name` (local header
/// offset 22, central directory header offset 24) to `size`.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn forge_uncompressed_size(bytes: &mut [u8], name: &[u8], size: u32) {
    let le = size.to_le_bytes();
    patch_entry(bytes, name, |b, central| {
        let at = if central { 24 } else { 22 };
        b[at..at + 4].copy_from_slice(&le);
    });
}

// ------------------------------------------------------------------ packing

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn skill_dir() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("pdf-tools");
    std::fs::create_dir_all(dir.join("scripts")).unwrap();
    std::fs::create_dir_all(dir.join(".git")).unwrap();
    std::fs::write(dir.join("SKILL.md"), MD).unwrap();
    std::fs::write(dir.join("scripts/run.py"), b"print(1)").unwrap();
    std::fs::write(dir.join(".git/HEAD"), b"ref").unwrap();
    std::fs::write(dir.join(".DS_Store"), b"x").unwrap();
    root
}

#[test]
fn a_directory_packs_deterministically_under_its_own_name() {
    let root = skill_dir();
    let dir = root.path().join("pdf-tools");
    let one = pack_dir(&dir, &ArchiveLimits::PRODUCT).unwrap();
    assert_eq!(one.filename, "pdf-tools.zip");
    assert_eq!(one.files, ["SKILL.md", "scripts/run.py"]);
    // the file times change; the bytes do not
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::write(dir.join("scripts/run.py"), b"print(1)").unwrap();
    let two = pack_dir(&dir, &ArchiveLimits::PRODUCT).unwrap();
    assert_eq!(one.bytes, two.bytes);
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(&one.bytes)).unwrap();
    let names: Vec<String> = (0..z.len())
        .map(|i| String::from_utf8(z.by_index(i).unwrap().name_raw().to_vec()).unwrap())
        .collect();
    assert_eq!(names, ["pdf-tools/SKILL.md", "pdf-tools/scripts/run.py"]);
}

#[cfg(unix)]
#[test]
fn a_symbolic_link_in_a_directory_is_refused_never_followed() {
    let root = skill_dir();
    let dir = root.path().join("pdf-tools");
    std::os::unix::fs::symlink("/etc/passwd", dir.join("passwd")).unwrap();
    assert_eq!(
        pack_dir(&dir, &ArchiveLimits::PRODUCT).unwrap_err().rule,
        "archive.entry_type"
    );
}

#[test]
fn an_oversize_file_in_a_directory_is_refused_before_it_is_read() {
    let root = skill_dir();
    let dir = root.path().join("pdf-tools");
    std::fs::write(dir.join("big.bin"), vec![0u8; 2_000]).unwrap();
    let small = ArchiveLimits {
        file_bytes: 1_000,
        ..ArchiveLimits::PRODUCT
    };
    assert_eq!(
        pack_dir(&dir, &small).unwrap_err().rule,
        "archive.file_too_large"
    );
}
