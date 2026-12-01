// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The one thing a copy of another component's file may differ in: its
//! licence header. Each file carries the header of its directory's edition
//! (Apache-2.0 in a Community directory such as this one, the proprietary
//! header in an Enterprise one), and the licence library, a repository of its
//! own, carries its own. So a copy is compared byte for byte after the
//! header. Only the exact headers in [`HEADERS`] are taken off; a file that
//! starts with anything else is compared whole.
//!
//! The same rule as the services' `tests/common/copies.rs`. Included by path
//! (`#[path = "support/licence_header.rs"] mod licence_header;`).

/// The licence headers a copy may carry, each with the line break that ends
/// it. Spelled in parts so that no header tool reads them as this file's own.
const HEADERS: [&str; 3] = [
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
    concat!(
        "// Copy",
        "right (c) 2026 Brutor AI Ltd. All rights ",
        "reserved.\n",
        "// Proprietary ",
        "and Confidential.\n"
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
