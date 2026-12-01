// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The files this service keeps as copies of other components' files, and
//! the one thing a copy may differ in: its licence header.
//!
//! Each file carries the header of its directory's edition: Apache-2.0 in a
//! Community directory, the proprietary header in an Enterprise one. So a
//! copy is compared with the others byte for byte after the header. Only the
//! exact headers in [`HEADERS`] are taken off; a file that starts with
//! anything else is compared whole.
//!
//! [`sibling`] finds another component of the repository: its directory
//! beside this one (`../<directory>`). One that is not there is skipped and the skip is
//! printed, except where the run says every component is there
//! (`BRUTOR_TEST_SIBLINGS=required`, the private repository's CI): there it
//! is a failure, so no guard compares nothing and passes.
//!
//! The same file in every Rust service that keeps copies. Included by path
//! (`#[path = "common/copies.rs"] mod copies;`).

use std::path::{Path, PathBuf};

/// The licence headers a copy may carry, each with the line break that ends
/// it. Spelled in parts so that no header tool reads them as this file's own.
const HEADERS: [&str; 2] = [
    concat!(
        "// Copy",
        "right 2026 Brutor AI Ltd.\n",
        "// SPDX-",
        "License-Identifier: Apache-2.0\n"
    ),
    concat!(
        "// Copy",
        "right 2026 Brutor AI Ltd. All rights ",
        "reserved.\n",
        "// SPDX-",
        "License-Identifier: LicenseRef-Brutor-",
        "Proprietary\n"
    ),
];

/// `text` without its licence header, when it starts with one of
/// [`HEADERS`]; otherwise `text` whole.
pub fn without_licence_header(text: &str) -> &str {
    HEADERS
        .iter()
        .find_map(|header| text.strip_prefix(header))
        .unwrap_or(text)
}

/// The directory of the component `name`: `../<name>` beside `root`. `None`
/// when it is not there, and the skip is printed; a failure when the run
/// requires every component.
pub fn sibling(root: &Path, name: &str) -> Option<PathBuf> {
    let found = Some(root.join("..").join(name)).filter(|dir| dir.is_dir());
    if found.is_none() {
        assert!(
            std::env::var("BRUTOR_TEST_SIBLINGS").as_deref() != Ok("required"),
            "BRUTOR_TEST_SIBLINGS=required and {name} is not there (../{name})"
        );
        eprintln!("SKIPPED: {name} is not there");
    }
    found
}

/// `file` of the tree at `root` is each sibling's `file`, byte for byte
/// after the licence header. The siblings compared, in order.
pub fn same_in(root: &Path, file: &str, siblings: &[&str]) -> Vec<String> {
    let path = root.join(file);
    let mine = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut compared = Vec::new();
    for name in siblings {
        let Some(dir) = sibling(root, name) else {
            continue;
        };
        let path = dir.join(file);
        let theirs = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{name} has no {file}: {}: {e}", path.display()));
        assert!(
            without_licence_header(&mine) == without_licence_header(&theirs),
            "{file} differs from {name}'s copy (its licence header apart)"
        );
        compared.push((*name).to_string());
    }
    compared
}

/// The proof that only a licence header is taken off: run by a test of every
/// including guard.
pub fn check_the_headers() {
    let body = "//! The shared text.\n\nfn shared() {}\n";
    for header in HEADERS {
        let copy = format!("{header}{body}");
        assert_eq!(without_licence_header(&copy), body, "{header}");
    }
    // Anything else is the file's own text, and is compared.
    for text in [
        body.to_string(),
        format!(
            "// Copy{} 2026 Someone Else.\n// SPDX-{}: MIT\n{body}",
            "right", "License-Identifier"
        ),
        format!("{}{body}", &HEADERS[0][..HEADERS[0].len() - 1]),
        format!("\n{}{body}", HEADERS[1]),
    ] {
        assert_eq!(without_licence_header(&text), text);
    }
    // Two copies that differ after the header still differ.
    let a = format!("{}{body}", HEADERS[0]);
    let b = format!("{}{body}// added\n", HEADERS[1]);
    assert_ne!(without_licence_header(&a), without_licence_header(&b));
}
