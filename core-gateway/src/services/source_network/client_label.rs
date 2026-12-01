// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The client label of a user agent: `<product>/<major>`.
//!
//! The text before the first space, split at its first `/` into product and
//! version. The product is lowercased, every character outside `[a-z0-9._-]`
//! becomes `-`, and it is cut to 40 characters; the major version is the
//! version's leading digits (at most 20). The label is `<product>/<major>`, or
//! `<product>` when there is no numeric major, or `none` when there is no
//! user agent or no product. Minor versions never make a new label, so an
//! upgrade of a library is not a new client.

const PRODUCT_MAX: usize = 40;
const MAJOR_MAX: usize = 20;
const NONE: &str = "none";

/// The client label of `user_agent`.
pub fn client_label(user_agent: Option<&str>) -> String {
    let Some(ua) = user_agent.map(str::trim).filter(|ua| !ua.is_empty()) else {
        return NONE.to_string();
    };
    let first = ua.split(char::is_whitespace).next().unwrap_or("");
    let (product, version) = first.split_once('/').unwrap_or((first, ""));
    let product: String = product
        .chars()
        .flat_map(char::to_lowercase)
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .take(PRODUCT_MAX)
        .collect();
    if product.is_empty() {
        return NONE.to_string();
    }
    let major: String = version
        .chars()
        .take_while(char::is_ascii_digit)
        .take(MAJOR_MAX)
        .collect();
    if major.is_empty() {
        product
    } else {
        format!("{product}/{major}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn label(ua: &str) -> String {
        client_label(Some(ua))
    }

    #[test]
    fn product_and_major() {
        assert_eq!(label("python-requests/2.32.3"), "python-requests/2");
        assert_eq!(label("curl/8.7.1"), "curl/8");
        assert_eq!(label("Mozilla/5.0 (X11; Linux)"), "mozilla/5");
        assert_eq!(
            label("brutor-agent-auth/0.1.0 python/3.12"),
            "brutor-agent-auth/0"
        );
    }

    #[test]
    fn a_minor_upgrade_is_the_same_client() {
        assert_eq!(label("curl/8.7.1"), label("curl/8.11.0"));
        assert_ne!(label("curl/8.7.1"), label("curl/7.88.1"));
    }

    #[test]
    fn no_numeric_major_is_the_product_alone() {
        assert_eq!(label("okhttp"), "okhttp");
        assert_eq!(label("Go-http-client/beta"), "go-http-client");
    }

    #[test]
    fn nothing_is_none() {
        assert_eq!(client_label(None), "none");
        assert_eq!(client_label(Some("")), "none");
        assert_eq!(client_label(Some("   ")), "none");
        assert_eq!(label("/1.0"), "none");
    }

    #[test]
    fn hostile_input_is_cut_and_tamed() {
        assert_eq!(label("<script>alert(1)</script>"), "-script-alert-1--");
        let long = format!("{}/1.0", "a".repeat(500));
        assert_eq!(label(&long), format!("{}/1", "a".repeat(40)));
        let digits = format!("x/{}", "9".repeat(500));
        assert_eq!(label(&digits), format!("x/{}", "9".repeat(20)));
        assert_eq!(label("Ünïcødé/3"), "-n-c-d-/3");
        assert!(label(&"é".repeat(500)).chars().count() <= 64);
    }
}
