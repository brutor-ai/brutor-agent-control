// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The skill bundle unpack: what it writes, and every refusal (zip slip
//! first among them), each proved to leave nothing behind.

use std::io::Write;
use std::path::Path;

use brutor_cli::bundle::{UnpackError, UnpackLimits, unpack_zip};
use zip::write::SimpleFileOptions;

enum E<'a> {
    File(&'a str, &'a [u8]),
    Mode(&'a str, &'a [u8], u32),
    Dir(&'a str),
    Link(&'a str, &'a str),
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
                E::Mode(name, data, mode) => {
                    z.start_file(*name, opts.unix_permissions(*mode)).unwrap();
                    z.write_all(data).unwrap();
                }
                E::Dir(name) => z.add_directory(*name, opts).unwrap(),
                E::Link(name, target) => z.add_symlink(*name, *target, opts).unwrap(),
            }
        }
        z.finish().unwrap();
    }
    buf.into_inner()
}

/// The parent holds nothing but what the test put there: no target, no staging directory.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn assert_nothing_written(parent: &Path) {
    let left: Vec<_> = std::fs::read_dir(parent)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert!(left.is_empty(), "left behind: {left:?}");
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn refused(entries: &[E<'_>]) -> UnpackError {
    refused_with(&zip_of(entries), &UnpackLimits::SKILL)
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn refused_with(bytes: &[u8], limits: &UnpackLimits) -> UnpackError {
    let dir = tempfile::tempdir().unwrap();
    let err = unpack_zip(bytes, &dir.path().join("skill"), limits).unwrap_err();
    assert_nothing_written(dir.path());
    err
}

#[test]
fn a_bundle_unpacks_into_a_new_directory() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("skills").join("pr-review");
    let got = unpack_zip(
        &zip_of(&[
            E::File("SKILL.md", b"# Test skill"),
            E::Dir("scripts/"),
            E::Mode("scripts/run.py", b"print('hi')", 0o755),
            E::File("refs/deep/notes.md", b"n"),
        ]),
        &target,
        &UnpackLimits::SKILL,
    )
    .unwrap();
    assert_eq!(
        got.files,
        ["SKILL.md", "refs/deep/notes.md", "scripts/run.py"]
    );
    assert_eq!(got.total_bytes, 12 + 11 + 1);
    assert_eq!(
        std::fs::read_to_string(target.join("SKILL.md")).unwrap(),
        "# Test skill"
    );
    assert_eq!(
        std::fs::read_to_string(target.join("scripts/run.py")).unwrap(),
        "print('hi')"
    );
    // only the target is left in its parent
    let names: Vec<_> = std::fs::read_dir(target.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["pr-review"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &str| {
            std::fs::metadata(target.join(p))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777
        };
        assert_eq!(mode("scripts/run.py"), 0o755 & !umask());
        assert_eq!(mode("SKILL.md"), 0o644 & !umask());
    }
}

#[cfg(unix)]
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn umask() -> u32 {
    // The mode a new file gets is the requested one less the umask: read it
    // back from a file created with 0o777.
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("probe");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o777)
        .open(&p)
        .unwrap();
    0o777 & !(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777)
}

#[cfg(unix)]
#[test]
fn setuid_and_setgid_bits_are_never_written() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("s");
    unpack_zip(
        &zip_of(&[E::Mode("run", b"x", 0o6755)]),
        &target,
        &UnpackLimits::SKILL,
    )
    .unwrap();
    let mode = std::fs::metadata(target.join("run"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o7000, 0, "{mode:o}");
}

#[test]
fn zip_slip_is_refused() {
    for name in [
        "../evil.txt",
        "a/../../evil.txt",
        "a/../b.txt",
        "./a.txt",
        "/etc/passwd",
        "..\\evil.txt",
        "a\\..\\..\\evil.txt",
        "C:/evil.txt",
        "C:evil.txt",
        "a//b.txt",
        "file.txt:stream",
    ] {
        let err = refused(&[E::File("SKILL.md", b"ok"), E::File(name, b"pwned")]);
        assert!(
            matches!(err, UnpackError::UnsafePath { .. }),
            "{name}: {err}"
        );
    }
}

#[test]
fn names_a_file_system_would_change_are_refused() {
    for name in [
        "CON",
        "nul.txt",
        "scripts/com1.py",
        "Lpt9",
        "a./b",
        "a /b",
        "trailing.",
        "q?.md",
        "x|y",
        "t\u{1}.md",
    ] {
        let err = refused(&[E::File(name, b"x")]);
        assert!(
            matches!(err, UnpackError::UnsafePath { .. }),
            "{name}: {err}"
        );
    }
}

#[test]
fn a_symbolic_link_is_refused() {
    let err = refused(&[E::File("SKILL.md", b"ok"), E::Link("link", "/etc")]);
    assert!(
        matches!(
            err,
            UnpackError::UnsupportedEntry {
                reason: "a symbolic link",
                ..
            }
        ),
        "{err}"
    );
    // the classic two-step: a link, then a file through it
    let err = refused(&[E::Link("dir", "/tmp"), E::File("dir/evil", b"x")]);
    assert!(matches!(err, UnpackError::UnsupportedEntry { .. }), "{err}");
}

/// Every occurrence of `from` in the archive's bytes (its local and central
/// headers) replaced by `to`, of the same length: names a writer refuses.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn renamed(mut bytes: Vec<u8>, from: &str, to: &str) -> Vec<u8> {
    assert_eq!(from.len(), to.len());
    let (from, to) = (from.as_bytes(), to.as_bytes());
    let mut i = 0;
    while i + from.len() <= bytes.len() {
        if &bytes[i..i + from.len()] == from {
            bytes[i..i + from.len()].copy_from_slice(to);
        }
        i += 1;
    }
    bytes
}

#[test]
fn duplicates_are_refused_case_insensitively() {
    let bytes = renamed(
        zip_of(&[E::File("SKILL.md", b"a"), E::File("SKILL.mX", b"b")]),
        "SKILL.mX",
        "SKILL.md",
    );
    let err = refused_with(&bytes, &UnpackLimits::SKILL);
    assert!(matches!(err, UnpackError::Duplicate { .. }), "{err}");
    let err = refused(&[E::File("SKILL.md", b"a"), E::File("skill.md", b"b")]);
    assert!(matches!(err, UnpackError::Duplicate { .. }), "{err}");
    let err = refused(&[E::File("a", b"a"), E::File("a/b", b"b")]);
    assert!(matches!(err, UnpackError::Duplicate { .. }), "{err}");
    let err = refused(&[E::File("A/b", b"b"), E::File("a", b"a")]);
    assert!(matches!(err, UnpackError::Duplicate { .. }), "{err}");
    let err = refused(&[E::Dir("a/"), E::File("a", b"a")]);
    assert!(matches!(err, UnpackError::Duplicate { .. }), "{err}");
}

#[test]
fn a_directory_named_twice_is_refused() {
    let bytes = renamed(
        zip_of(&[E::Dir("d/"), E::Dir("e/"), E::File("d/f", b"1")]),
        "e/",
        "d/",
    );
    let err = refused_with(&bytes, &UnpackLimits::SKILL);
    assert!(matches!(err, UnpackError::Duplicate { .. }), "{err}");
}

#[test]
fn limits_on_entries_files_and_path_depth() {
    let limits = UnpackLimits {
        max_entries: 3,
        max_files: 2,
        max_file_bytes: 100,
        max_total_bytes: 150,
        max_path_segments: 3,
    };
    let err = refused_with(
        &zip_of(&[E::Dir("a/"), E::Dir("b/"), E::Dir("c/"), E::Dir("d/")]),
        &limits,
    );
    assert!(
        matches!(
            err,
            UnpackError::TooLarge {
                what: "entries",
                ..
            }
        ),
        "{err}"
    );
    let err = refused_with(
        &zip_of(&[E::File("a", b"1"), E::File("b", b"2"), E::File("c", b"3")]),
        &limits,
    );
    assert!(
        matches!(err, UnpackError::TooLarge { what: "files", .. }),
        "{err}"
    );
    let err = refused_with(&zip_of(&[E::File("a/b/c/d", b"1")]), &limits);
    assert!(
        matches!(
            err,
            UnpackError::UnsafePath {
                reason: "too many path segments",
                ..
            }
        ),
        "{err}"
    );
    let err = refused_with(&zip_of(&[E::File("a", &[b'x'; 101])]), &limits);
    assert!(
        matches!(
            err,
            UnpackError::TooLarge {
                what: "bytes of one file",
                ..
            }
        ),
        "{err}"
    );
    let err = refused_with(
        &zip_of(&[E::File("a", &[b'x'; 100]), E::File("b", &[b'x'; 51])]),
        &limits,
    );
    assert!(
        matches!(
            err,
            UnpackError::TooLarge {
                what: "bytes in all",
                ..
            }
        ),
        "{err}"
    );
}

#[test]
fn the_skill_limits_are_the_products() {
    assert_eq!(UnpackLimits::default(), UnpackLimits::SKILL);
    assert_eq!(UnpackLimits::SKILL.max_files, 512);
    assert_eq!(UnpackLimits::SKILL.max_file_bytes, 10_000_000);
    assert_eq!(UnpackLimits::SKILL.max_total_bytes, 30_000_000);
    assert_eq!(UnpackLimits::SKILL.max_path_segments, 12);
}

/// A zip bomb: the declared size is forged small, the data inflates past the
/// limit. The bytes actually decompressed are what is counted.
#[test]
fn a_forged_uncompressed_size_does_not_get_past_the_limit() {
    let big = vec![b'a'; 200_000];
    let mut bytes = zip_of(&[E::File("bomb.txt", &big)]);
    forge_uncompressed_size(&mut bytes, 10);
    let limits = UnpackLimits {
        max_file_bytes: 1_000,
        max_total_bytes: 1_000,
        ..UnpackLimits::SKILL
    };
    let err = refused_with(&bytes, &limits);
    assert!(
        matches!(
            err,
            UnpackError::TooLarge { .. } | UnpackError::Damaged { .. }
        ),
        "{err}"
    );
}

/// Rewrite every uncompressed-size field (local header offset 22, central
/// directory header offset 24) to `size`.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn forge_uncompressed_size(bytes: &mut [u8], size: u32) {
    let le = size.to_le_bytes();
    let mut i = 0;
    while i + 4 <= bytes.len() {
        match bytes[i..i + 4] {
            [0x50, 0x4b, 0x03, 0x04] => bytes[i + 22..i + 26].copy_from_slice(&le),
            [0x50, 0x4b, 0x01, 0x02] => bytes[i + 24..i + 28].copy_from_slice(&le),
            _ => {}
        }
        i += 1;
    }
}

#[test]
fn a_damaged_entry_is_refused() {
    let mut bytes = zip_of(&[E::File("a.txt", b"hello world, hello world")]);
    // flip a byte of the stored data: the CRC no longer matches
    let pos = bytes.windows(5).position(|w| w == b"hello").unwrap_or(40);
    bytes[pos] ^= 0xff;
    let err = refused_with(&bytes, &UnpackLimits::SKILL);
    assert!(
        matches!(err, UnpackError::Damaged { .. } | UnpackError::NotAZip(_)),
        "{err}"
    );
}

#[test]
fn not_a_zip_is_refused() {
    let err = refused_with(b"definitely not a zip", &UnpackLimits::SKILL);
    assert!(matches!(err, UnpackError::NotAZip(_)), "{err}");
}

#[test]
fn an_existing_target_is_never_written_into() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("skill");
    std::fs::create_dir(&target).unwrap();
    std::fs::write(target.join("keep.txt"), "mine").unwrap();
    let err = unpack_zip(
        &zip_of(&[E::File("keep.txt", b"theirs")]),
        &target,
        &UnpackLimits::SKILL,
    )
    .unwrap_err();
    assert!(matches!(err, UnpackError::TargetExists(_)), "{err}");
    assert_eq!(
        std::fs::read_to_string(target.join("keep.txt")).unwrap(),
        "mine"
    );
}

#[cfg(unix)]
#[test]
fn a_target_that_is_a_symbolic_link_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = dir.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    let target = dir.path().join("skill");
    std::os::unix::fs::symlink(&elsewhere, &target).unwrap();
    let err = unpack_zip(
        &zip_of(&[E::File("a", b"x")]),
        &target,
        &UnpackLimits::SKILL,
    )
    .unwrap_err();
    assert!(matches!(err, UnpackError::TargetExists(_)), "{err}");
    assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
}

#[test]
fn a_late_refusal_leaves_nothing_of_the_early_entries() {
    // the first entries are fine and would be written; the last one is over the limit
    let limits = UnpackLimits {
        max_file_bytes: 10,
        max_total_bytes: 25,
        ..UnpackLimits::SKILL
    };
    let mut bytes = zip_of(&[
        E::File("a", b"0123456789"),
        E::File("b", b"0123456789"),
        E::File("c", &[b'x'; 10]),
    ]);
    forge_uncompressed_size(&mut bytes, 1);
    let err = refused_with(&bytes, &limits);
    assert!(
        matches!(
            err,
            UnpackError::TooLarge { .. } | UnpackError::Damaged { .. }
        ),
        "{err}"
    );
}
