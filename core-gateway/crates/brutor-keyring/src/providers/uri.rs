// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Key names of the backends whose names have a structure: a PKCS#11 URI
//! (the PKCS#11 URI scheme) and an Azure Key Vault key identifier.

/// A PKCS#11 key named by PKCS#11 URI attributes: the token's label and
/// the object's label and/or id. Only the path attributes this backend
/// uses are accepted (`token`, `object`, `id`, `type`); anything else is
/// refused rather than ignored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pkcs11Uri {
    pub token: String,
    pub object: Option<String>,
    pub id: Option<Vec<u8>>,
}

fn pct_decode(raw: &str) -> Result<Vec<u8>, String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = raw
                .get(i + 1..i + 3)
                .ok_or_else(|| format!("{raw}: a % is not followed by two hex digits"))?;
            out.push(u8::from_str_radix(hex, 16).map_err(|_| format!("{raw}: %{hex} is not hex"))?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn pct_encode(bytes: &[u8], all: bool) -> String {
    let mut out = String::new();
    for b in bytes {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~');
        if unreserved && !all {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{b:02x}"));
        }
    }
    out
}

impl Pkcs11Uri {
    /// Parse `pkcs11:token=<label>;object=<label>[;id=<pct-encoded>][;type=secret-key]`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let Some(path) = raw.strip_prefix("pkcs11:") else {
            return Err("it must start with pkcs11: (the PKCS#11 URI scheme)".into());
        };
        if path.contains('?') {
            return Err("query attributes (?pin-value=, ?module-path=) are not taken: the module and the PIN have their own variables".into());
        }
        let (mut token, mut object, mut id) = (None, None, None);
        for attr in path.split(';').filter(|a| !a.is_empty()) {
            let (name, value) = attr
                .split_once('=')
                .ok_or_else(|| format!("{attr} is not name=value"))?;
            let decoded = pct_decode(value)?;
            match name {
                "token" => {
                    token = Some(
                        String::from_utf8(decoded).map_err(|_| "token is not UTF-8".to_string())?,
                    )
                }
                "object" => {
                    object = Some(
                        String::from_utf8(decoded)
                            .map_err(|_| "object is not UTF-8".to_string())?,
                    )
                }
                "id" => id = Some(decoded),
                "type" if value == "secret-key" || value == "private" => {}
                other => {
                    return Err(format!(
                        "the attribute {other} is not taken (token, object, id, type)"
                    ));
                }
            }
        }
        let token = token
            .filter(|t| !t.is_empty())
            .ok_or("it names no token (token=<label>)")?;
        if object.as_deref().is_none_or(str::is_empty) && id.as_deref().is_none_or(<[u8]>::is_empty)
        {
            return Err("it names no object (object=<label> or id=<hex>)".into());
        }
        Ok(Self { token, object, id })
    }

    /// The canonical spelling written as a key reference: token, then
    /// object, then id, each percent-encoded.
    pub fn canonical(&self) -> String {
        let mut out = format!("pkcs11:token={}", pct_encode(self.token.as_bytes(), false));
        if let Some(o) = &self.object {
            out.push_str(&format!(";object={}", pct_encode(o.as_bytes(), false)));
        }
        if let Some(id) = &self.id {
            out.push_str(&format!(";id={}", pct_encode(id, true)));
        }
        out
    }
}

/// An Azure Key Vault (or Managed HSM) key identifier:
/// `https://<host>/keys/<name>[/<version>]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AzureKeyId {
    /// `https://<host>` (with a port, if any).
    pub vault: String,
    pub name: String,
    pub version: Option<String>,
}

impl AzureKeyId {
    /// Parse an identifier; `None` when it is not one.
    pub fn parse(raw: &str) -> Option<Self> {
        let rest = raw.strip_prefix("https://")?;
        let (host, path) = rest.split_once('/')?;
        if host.is_empty() || host.contains(['@', '?', '#']) {
            return None;
        }
        let mut parts = path.trim_end_matches('/').split('/');
        if parts.next()? != "keys" {
            return None;
        }
        let name = parts.next()?.to_owned();
        let version = parts.next().map(str::to_owned);
        if parts.next().is_some() {
            return None;
        }
        let ok =
            |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if !ok(&name) || version.as_deref().is_some_and(|v| !ok(v)) {
            return None;
        }
        Some(Self {
            vault: format!("https://{}", host.to_ascii_lowercase()),
            name,
            version,
        })
    }

    /// The identifier without its version.
    pub fn versionless(&self) -> String {
        format!("{}/keys/{}", self.vault, self.name)
    }

    /// The identifier, with its version when it has one.
    pub fn full(&self) -> String {
        match &self.version {
            Some(v) => format!("{}/{v}", self.versionless()),
            None => self.versionless(),
        }
    }

    /// Whether `other` is this key (any version, when this one names none;
    /// that version, when it does). Names compare case-insensitively, as
    /// Key Vault does.
    pub fn covers(&self, other: &AzureKeyId) -> bool {
        self.vault == other.vault
            && self.name.eq_ignore_ascii_case(&other.name)
            && match &self.version {
                None => true,
                Some(v) => other
                    .version
                    .as_deref()
                    .is_some_and(|o| o.eq_ignore_ascii_case(v)),
            }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkcs11_uris_parse_and_canonicalise() {
        let u = Pkcs11Uri::parse("pkcs11:object=brutor%20root;token=prod;type=secret-key").unwrap();
        assert_eq!(u.token, "prod");
        assert_eq!(u.object.as_deref(), Some("brutor root"));
        assert_eq!(u.canonical(), "pkcs11:token=prod;object=brutor%20root");
        let id = Pkcs11Uri::parse("pkcs11:token=t;id=%01%ff").unwrap();
        assert_eq!(id.id.as_deref(), Some(&[1u8, 0xff][..]));
        assert_eq!(Pkcs11Uri::parse(&id.canonical()).unwrap(), id);
        for bad in [
            "token=t;object=o",
            "pkcs11:object=o",
            "pkcs11:token=t",
            "pkcs11:token=t;object=o?pin-value=1234",
            "pkcs11:token=t;object=o;slot-id=1",
            "pkcs11:token=t;object=%zz",
        ] {
            assert!(Pkcs11Uri::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn azure_key_ids_parse_and_cover_their_versions() {
        let k = AzureKeyId::parse("https://Brutor.vault.azure.net/keys/root").unwrap();
        assert_eq!(k.vault, "https://brutor.vault.azure.net");
        let v = AzureKeyId::parse("https://brutor.vault.azure.net/keys/root/0123abcd").unwrap();
        assert!(k.covers(&v));
        assert!(!v.covers(&k));
        assert!(v.covers(&v.clone()));
        let other = AzureKeyId::parse("https://evil.vault.azure.net/keys/root/0123abcd").unwrap();
        assert!(!k.covers(&other));
        for bad in [
            "http://v.vault.azure.net/keys/k",
            "https://v.vault.azure.net/secrets/k",
            "https://v.vault.azure.net/keys/",
            "https://v.vault.azure.net/keys/k/v/x",
            "https://user@v.vault.azure.net/keys/k",
        ] {
            assert!(AzureKeyId::parse(bad).is_none(), "{bad}");
        }
    }
}
