// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! SPIFFE IDs, from the SPIFFE ID specification: `spiffe://<trust domain>`
//! followed by an optional path. The rules are checked in a fixed order and
//! the first that fails is the reason (`tests/fixtures/spiffe_id_cases.json`,
//! which the control plane's parser runs too).

/// A parsed SPIFFE ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpiffeId {
    /// The trust domain: lower case letters, digits, `.`, `_` and `-`.
    pub trust_domain: String,
    /// The path, starting with `/`; empty when the ID names the trust
    /// domain itself (which a workload subject may not).
    pub path: String,
}

/// Why a string is not a SPIFFE ID, in the order the rules are checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalid {
    TooLong,
    Scheme,
    QueryOrFragment,
    TrustDomainEmpty,
    TrustDomainTooLong,
    TrustDomainChar,
    PathTrailingSlash,
    PathEmptySegment,
    PathDotSegment,
    PathChar,
}

impl Invalid {
    /// Every reason, in the order the rules are checked.
    pub const ALL: [Invalid; 10] = [
        Invalid::TooLong,
        Invalid::Scheme,
        Invalid::QueryOrFragment,
        Invalid::TrustDomainEmpty,
        Invalid::TrustDomainTooLong,
        Invalid::TrustDomainChar,
        Invalid::PathTrailingSlash,
        Invalid::PathEmptySegment,
        Invalid::PathDotSegment,
        Invalid::PathChar,
    ];

    /// The reason's name, as the shared cases and the control plane spell it.
    pub fn as_str(self) -> &'static str {
        match self {
            Invalid::TooLong => "too_long",
            Invalid::Scheme => "scheme",
            Invalid::QueryOrFragment => "query_or_fragment",
            Invalid::TrustDomainEmpty => "trust_domain_empty",
            Invalid::TrustDomainTooLong => "trust_domain_too_long",
            Invalid::TrustDomainChar => "trust_domain_char",
            Invalid::PathTrailingSlash => "path_trailing_slash",
            Invalid::PathEmptySegment => "path_empty_segment",
            Invalid::PathDotSegment => "path_dot_segment",
            Invalid::PathChar => "path_char",
        }
    }
}

/// The longest SPIFFE ID, in bytes.
pub const MAX_LEN: usize = 2048;
/// The longest trust domain, in bytes.
pub const MAX_TRUST_DOMAIN_LEN: usize = 255;

const SCHEME: &str = "spiffe://";

/// Parse `id` as a SPIFFE ID. The rules are checked in order and the first
/// that fails is the reason.
pub fn parse(id: &str) -> Result<SpiffeId, Invalid> {
    if id.len() > MAX_LEN {
        return Err(Invalid::TooLong);
    }
    let Some(rest) = id.strip_prefix(SCHEME) else {
        return Err(Invalid::Scheme);
    };
    if id.contains(['?', '#']) {
        return Err(Invalid::QueryOrFragment);
    }
    let (trust_domain, path) = match rest.find('/') {
        Some(at) => rest.split_at(at),
        None => (rest, ""),
    };
    if trust_domain.is_empty() {
        return Err(Invalid::TrustDomainEmpty);
    }
    if trust_domain.len() > MAX_TRUST_DOMAIN_LEN {
        return Err(Invalid::TrustDomainTooLong);
    }
    if !trust_domain
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(Invalid::TrustDomainChar);
    }
    if !path.is_empty() {
        if path.ends_with('/') {
            return Err(Invalid::PathTrailingSlash);
        }
        let segments = || path[1..].split('/');
        if segments().any(str::is_empty) {
            return Err(Invalid::PathEmptySegment);
        }
        if segments().any(|s| s == "." || s == "..") {
            return Err(Invalid::PathDotSegment);
        }
        if !segments().all(|s| {
            s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        }) {
            return Err(Invalid::PathChar);
        }
    }
    Ok(SpiffeId {
        trust_domain: trust_domain.to_string(),
        path: path.to_string(),
    })
}

/// Why a SPIFFE ID is not a workload subject of an issuer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubjectProblem {
    /// Not a SPIFFE ID.
    Invalid(Invalid),
    /// It names a trust domain, not a workload.
    NoPath,
    /// Its trust domain is not the issuer's.
    TrustDomainMismatch,
}

impl SubjectProblem {
    pub fn as_str(self) -> &'static str {
        match self {
            SubjectProblem::Invalid(reason) => reason.as_str(),
            SubjectProblem::NoPath => "no_path",
            SubjectProblem::TrustDomainMismatch => "trust_domain_mismatch",
        }
    }
}

/// `id` as the subject of a workload whose issuer's trust domain is
/// `issuer_trust_domain`: a SPIFFE ID with a path, in that trust domain.
pub fn workload_subject(id: &str, issuer_trust_domain: &str) -> Result<SpiffeId, SubjectProblem> {
    let parsed = parse(id).map_err(SubjectProblem::Invalid)?;
    if parsed.path.is_empty() {
        return Err(SubjectProblem::NoPath);
    }
    if parsed.trust_domain != issuer_trust_domain {
        return Err(SubjectProblem::TrustDomainMismatch);
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_reasons_are_named_in_rule_order() {
        let names: Vec<&str> = super::Invalid::ALL.iter().map(|r| r.as_str()).collect();
        assert_eq!(
            names,
            [
                "too_long",
                "scheme",
                "query_or_fragment",
                "trust_domain_empty",
                "trust_domain_too_long",
                "trust_domain_char",
                "path_trailing_slash",
                "path_empty_segment",
                "path_dot_segment",
                "path_char",
            ]
        );
    }

    #[test]
    fn a_workload_subject_has_a_path_in_the_issuers_trust_domain() {
        use super::{SubjectProblem, workload_subject};
        assert!(workload_subject("spiffe://example.org/a", "example.org").is_ok());
        assert_eq!(
            workload_subject("spiffe://example.org", "example.org"),
            Err(SubjectProblem::NoPath)
        );
        assert_eq!(
            workload_subject("spiffe://other.org/a", "example.org"),
            Err(SubjectProblem::TrustDomainMismatch)
        );
        assert_eq!(
            workload_subject("spiffe://Example.org/a", "example.org")
                .map_err(SubjectProblem::as_str),
            Err("trust_domain_char")
        );
    }
}
