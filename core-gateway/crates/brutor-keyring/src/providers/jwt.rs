// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! RS256 assertions for the OAuth grants that sign with an RSA key: a
//! Google service account (the JWT bearer grant) and an Entra ID client
//! certificate (client assertion). PEM reading of the key and certificate.

use aws_lc_rs::rsa::KeyPair;
use aws_lc_rs::signature::RSA_PKCS1_SHA256;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

/// The DER bodies of every PEM block labelled `label` in `pem`.
pub(crate) fn pem_blocks(pem: &str, label: &str) -> Vec<Vec<u8>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut out = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(&begin) {
        let after = &rest[start + begin.len()..];
        let Some(stop) = after.find(&end) else { break };
        let body: String = after[..stop]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if let Ok(der) = STANDARD.decode(body.as_bytes()) {
            out.push(der);
        }
        rest = &after[stop + end.len()..];
    }
    out
}

/// An RSA private key from PEM: PKCS#8 (`PRIVATE KEY`) or PKCS#1
/// (`RSA PRIVATE KEY`).
pub(crate) fn rsa_key(pem: &str) -> Result<KeyPair, String> {
    if let Some(der) = pem_blocks(pem, "PRIVATE KEY").first() {
        return KeyPair::from_pkcs8(der)
            .map_err(|_| "the PKCS#8 key is not an RSA key that loads".to_string());
    }
    if let Some(der) = pem_blocks(pem, "RSA PRIVATE KEY").first() {
        return KeyPair::from_der(der).map_err(|_| "the PKCS#1 RSA key does not load".to_string());
    }
    Err("no RSA private key (PRIVATE KEY or RSA PRIVATE KEY) in the PEM".into())
}

/// A compact JWS of `header` and `claims`, signed RS256.
pub(crate) fn sign_rs256(
    key: &KeyPair,
    header: &serde_json::Value,
    claims: &serde_json::Value,
) -> Result<String, String> {
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let mut sig = vec![0u8; key.public_modulus_len()];
    key.sign(&RSA_PKCS1_SHA256, &rng, signing_input.as_bytes(), &mut sig)
        .map_err(|_| "the RSA signature failed".to_string())?;
    Ok(format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig)))
}

/// The SHA-256 thumbprint of a DER certificate, base64url (`x5t#S256`).
pub(crate) fn x5t_s256(cert_der: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(crate::crypto::sha256(cert_der))
}

/// The SHA-1 thumbprint of a DER certificate, base64url (`x5t`): Entra ID
/// matches a client certificate by it.
pub(crate) fn x5t_sha1(cert_der: &[u8]) -> String {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY, cert_der);
    URL_SAFE_NO_PAD.encode(d.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_blocks_are_read_in_order() {
        let pem = "junk\n-----BEGIN CERTIFICATE-----\nAAEC\n-----END CERTIFICATE-----\n\
                   -----BEGIN CERTIFICATE-----\nAwQF\n-----END CERTIFICATE-----\n";
        assert_eq!(
            pem_blocks(pem, "CERTIFICATE"),
            vec![vec![0, 1, 2], vec![3, 4, 5]]
        );
        assert!(pem_blocks(pem, "PRIVATE KEY").is_empty());
        assert!(rsa_key(pem).is_err());
    }
}
