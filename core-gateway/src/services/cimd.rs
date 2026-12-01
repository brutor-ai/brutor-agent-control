// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! CIMD — Client ID Metadata Documents (the successor to DCR
//! for MCP clients; see modelcontextprotocol PR #2858).
//!
//! A CIMD client presents `client_id = https://…` pointing at a JSON
//! metadata document it hosts (redirect_uris, client_name, …). No
//! registration round-trip. The gateway's inbound OAuth is a *facade*
//! over the tenant's IdP, which knows nothing about URL client ids —
//! so CIMD is honored by **bridging**:
//!
//!   1. `GET …/authorize` (gateway): fetch + validate the CIMD doc
//!      (SSRF-guarded), lazily DCR ONE gateway-owned client per
//!      (idp, cimd_url) at the IdP, stash the client's redirect/PKCE in
//!      Redis, and 302 the user-agent to the IdP with the gateway's own
//!      client + callback + PKCE.
//!   2. `GET …/callback` (gateway): swap the IdP's code for a
//!      gateway-minted `gwc_…` code, 302 back to the CIMD client's
//!      redirect_uri.
//!   3. `POST …/token`: a `gwc_…` code verifies the CLIENT's PKCE at the
//!      gateway, then exchanges the stashed upstream code with the IdP
//!      using the gateway client's credentials + PKCE.
//!
//! A client the IdP knows (registered through the facade's `/register`,
//! or an OAuth App Client of the tenant) is bridged the same way with its
//! own client id: the gateway's callback, the gateway's PKCE and the
//! gateway's `state` go upstream, so every authorization response passes
//! through the gateway, which checks the IdP's `iss` and names its own
//! ([`BridgedClient`]).

use crate::services::cache::usage_state::store::StoreConn;

use base64::Engine as _;
use rand::Rng as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Max CIMD document size. Matches the DCR body cap in `register_client`.
const MAX_DOC_BYTES: usize = 64 * 1024;
/// Authorize→callback window.
pub const BRIDGE_TTL_SECS: u64 = 600;
/// Callback→token window (single use).
pub const CODE_TTL_SECS: u64 = 120;

pub const BRIDGE_KEY_PREFIX: &str = "oauth:cimd:bridge:";
pub const CODE_KEY_PREFIX: &str = "oauth:cimd:code:";
/// Gateway-minted authorization codes carry this prefix so the token
/// endpoint can tell a bridged exchange from a direct IdP code.
pub const GW_CODE_PREFIX: &str = "gwc_";

/// A CIMD client id is an absolute https URL (the location of the
/// metadata document). Anything else is a regular registered client id.
pub fn is_cimd_client_id(client_id: &str) -> bool {
    client_id.starts_with("https://") && reqwest::Url::parse(client_id).is_ok()
}

/// Validated subset of a CIMD document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CimdDoc {
    pub client_id: String,
    pub redirect_uris: Vec<String>,
    pub client_name: Option<String>,
}

/// Validate a fetched metadata document against the URL it was fetched
/// from. Spec: the document's `client_id` MUST equal its own URL;
/// `redirect_uris` is required. Public clients only in v1 —
/// `token_endpoint_auth_method`, when present, must be `none` (the
/// bridge supplies its own confidential client upstream).
pub fn validate_doc(url: &str, doc: &Value) -> Result<CimdDoc, String> {
    let doc_client_id = doc
        .get("client_id")
        .and_then(|v| v.as_str())
        .ok_or("CIMD document is missing client_id")?;
    if doc_client_id != url {
        return Err(format!(
            "CIMD document client_id '{doc_client_id}' does not match its URL '{url}'"
        ));
    }
    let redirect_uris: Vec<String> = doc
        .get("redirect_uris")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|u| u.as_str())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    if redirect_uris.is_empty() {
        return Err("CIMD document has no redirect_uris".into());
    }
    if let Some(method) = doc
        .get("token_endpoint_auth_method")
        .and_then(|v| v.as_str())
        && method != "none"
    {
        return Err(format!(
            "CIMD clients are public clients; token_endpoint_auth_method '{method}' is not supported"
        ));
    }
    Ok(CimdDoc {
        client_id: doc_client_id.to_string(),
        redirect_uris,
        client_name: doc
            .get("client_name")
            .and_then(|v| v.as_str())
            .map(String::from),
    })
}

/// The policy a CIMD fetch is judged by: public destinations only. The
/// fetch runs on the unauthenticated authorize endpoint for a URL anyone may
/// name, and a client's metadata document is public by definition, so the
/// operator's allow-list (`BRUTOR_OUTBOUND_ALLOW_HOSTS`) does not open an
/// internal destination to it. The address classes are the outbound
/// policy's (`services::outbound_policy`).
fn fetch_policy() -> crate::services::outbound_policy::OutboundPolicy {
    crate::services::outbound_policy::OutboundPolicy::default()
}

/// The client every CIMD fetch uses: built through the outbound policy
/// (its resolver judges every address a name resolves to, its connector
/// every address it connects to), no redirects, quick to give up. `Err`
/// when it cannot be built, and every fetch fails.
fn fetch_client() -> Result<&'static reqwest::Client, String> {
    static CLIENT: std::sync::OnceLock<Result<reqwest::Client, String>> =
        std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| {
            crate::services::outbound_policy::client_builder_with(fetch_policy())
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(std::time::Duration::from_secs(5))
                .timeout(std::time::Duration::from_secs(10))
                .build()
                .map_err(|e| format!("HTTP client build failed: {e}"))
        })
        .as_ref()
        .map_err(Clone::clone)
}

/// Fetch a CIMD document with SSRF protections: https only, a public
/// destination only ([`fetch_policy`], judged on the URL, on every address
/// the name resolves to and on the address connected to), no redirects,
/// 10 s timeout, a body read with the 64 KiB cap as it streams, JSON.
/// The error says why, for the log; the caller answers a fixed text.
pub async fn fetch_document(url: &str) -> Result<Value, String> {
    let parsed = reqwest::Url::parse(url).map_err(|e| format!("Invalid CIMD URL: {e}"))?;
    if parsed.scheme() != "https" {
        return Err("CIMD client_id must be an https URL".into());
    }
    fetch_policy()
        .check_url(parsed.as_str())
        .map_err(|denied| denied.to_string())?;
    fetch_with(fetch_client()?, parsed.as_str()).await
}

/// GET `url` with `client`, and read the answer as a CIMD document: a
/// success status, at most [`MAX_DOC_BYTES`] (refused on its
/// `Content-Length`, or as soon as the streamed body passes it), JSON.
async fn fetch_with(client: &reqwest::Client, url: &str) -> Result<Value, String> {
    let resp = client
        .get(url)
        .header("accept", "application/json")
        .send()
        .await
        .map_err(|e| format!("CIMD document fetch failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("CIMD document fetch returned {}", resp.status()));
    }
    let bytes = crate::services::mcp_limits::read_capped(resp, Some(MAX_DOC_BYTES), None)
        .await
        .map_err(|e| match e {
            crate::services::mcp_limits::BodyReadError::TooLarge(_) => {
                format!("CIMD document exceeds {MAX_DOC_BYTES} byte limit")
            }
            crate::services::mcp_limits::BodyReadError::Upstream(e) => {
                format!("CIMD document read failed: {e}")
            }
            crate::services::mcp_limits::BodyReadError::Deadline => {
                "CIMD document read timed out".to_string()
            }
        })?;
    serde_json::from_slice(&bytes).map_err(|e| format!("CIMD document is not valid JSON: {e}"))
}

// ── PKCE (RFC 7636, S256 only) ─────────────────────────────────────────

pub fn random_token(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rng().fill(&mut buf[..]);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

pub fn s256_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
}

pub fn verify_s256(verifier: &str, challenge: &str) -> bool {
    // Constant-time not required — the challenge is not a secret (it
    // traveled in the authorize redirect); correctness is what matters.
    s256_challenge(verifier) == challenge
}

// ── Bridge state (Redis-persisted between the three legs) ──────────────

/// Which client a bridged flow is for, and what the token leg needs of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BridgedClient {
    /// A CIMD client (its client id is its metadata document's URL),
    /// bridged with the gateway-owned IdP client of that document.
    Cimd {
        cimd_url: String,
        /// The `oauth_cimd_clients` row the secret is sealed for.
        cimd_client_row: String,
        /// Sealed for that row with the installation keyring; None for IdPs
        /// that issued a public gateway client.
        idp_client_secret_enc: Option<String>,
    },
    /// A client the IdP knows by the client id it presents (registered
    /// through the facade, or an OAuth App Client of the tenant). It
    /// authenticates at the facade's token endpoint as it would at the IdP's.
    Registered,
}

/// Everything the callback + token legs need, written at authorize time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeState {
    pub tenant_id: String,
    pub mcp_server_id: String,
    pub idp_server_id: String,
    /// The client id the client presented at the facade (and must present
    /// again at its token endpoint).
    pub client_id: String,
    pub client: BridgedClient,
    pub client_redirect_uri: String,
    pub client_state: Option<String>,
    /// The client's S256 challenge, required of every client at the
    /// authorize step.
    pub client_code_challenge: Option<String>,
    /// The client was confidential when the flow started (a facade-registered
    /// client with a secret, or an OAuth App Client of type `confidential`):
    /// it authenticates at the token endpoint, as it does when it is
    /// confidential then.
    #[serde(default)]
    pub client_confidential: bool,
    pub gateway_verifier: String,
    pub gateway_callback: String,
    /// The client id the gateway presents to the IdP.
    pub idp_client_id: String,
    /// The resource (RFC 8707) the client asked authorization for, checked
    /// at authorize to be one this facade issues tokens for; its token
    /// request may name it again, never another one.
    pub resource: Option<String>,
}

/// BridgeState + the IdP's authorization code, written at callback time
/// under the gateway-minted `gwc_…` code.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeState {
    pub bridge: BridgeState,
    pub upstream_code: String,
    /// When the code stops being redeemable (Unix seconds): a code put back
    /// after a failed upstream exchange keeps its first deadline.
    pub expires_at: i64,
}

impl CodeState {
    /// Seconds left before [`Self::expires_at`], if any.
    pub fn remaining_secs(&self, now: i64) -> Option<u64> {
        u64::try_from(self.expires_at - now).ok().filter(|s| *s > 0)
    }
}

pub async fn redis_put_json<T: Serialize>(
    redis: &mut StoreConn,
    key: &str,
    value: &T,
    ttl_secs: u64,
) -> Result<(), String> {
    let payload = serde_json::to_string(value).map_err(|e| e.to_string())?;
    redis::cmd("SET")
        .arg(key)
        .arg(payload)
        .arg("EX")
        .arg(ttl_secs)
        .query_async::<()>(redis)
        .await
        .map_err(|e| e.to_string())
}

/// Single-use read: GETDEL so a replayed code/state finds nothing.
pub async fn redis_take_json<T: for<'de> Deserialize<'de>>(
    redis: &mut StoreConn,
    key: &str,
) -> Result<Option<T>, String> {
    let raw: Option<String> = redis::cmd("GETDEL")
        .arg(key)
        .query_async(redis)
        .await
        .map_err(|e| e.to_string())?;
    match raw {
        None => Ok(None),
        Some(s) => serde_json::from_str(&s)
            .map(Some)
            .map_err(|e| e.to_string()),
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn cimd_client_id_detection() {
        assert!(is_cimd_client_id(
            "https://cli.example.com/oauth/client.json"
        ));
        assert!(!is_cimd_client_id("http://cli.example.com/client.json"));
        assert!(!is_cimd_client_id("my-registered-client"));
        assert!(!is_cimd_client_id("https://"));
    }

    #[test]
    fn doc_validation_happy_path() {
        let url = "https://cli.example.com/client.json";
        let doc = json!({
            "client_id": url,
            "client_name": "Example CLI",
            "redirect_uris": ["http://127.0.0.1:33418/callback", "http://localhost:33418/callback"],
            "token_endpoint_auth_method": "none"
        });
        let parsed = validate_doc(url, &doc).unwrap();
        assert_eq!(parsed.client_id, url);
        assert_eq!(parsed.redirect_uris.len(), 2);
        assert_eq!(parsed.client_name.as_deref(), Some("Example CLI"));
    }

    #[test]
    fn doc_validation_rejects_mismatched_client_id() {
        let doc = json!({
            "client_id": "https://evil.example.com/client.json",
            "redirect_uris": ["http://127.0.0.1:1/cb"]
        });
        assert!(
            validate_doc("https://cli.example.com/client.json", &doc)
                .unwrap_err()
                .contains("does not match")
        );
    }

    #[test]
    fn doc_validation_rejects_missing_redirects_and_confidential_clients() {
        let url = "https://cli.example.com/client.json";
        assert!(validate_doc(url, &json!({"client_id": url})).is_err());
        let confidential = json!({
            "client_id": url,
            "redirect_uris": ["http://127.0.0.1:1/cb"],
            "token_endpoint_auth_method": "client_secret_post"
        });
        assert!(
            validate_doc(url, &confidential)
                .unwrap_err()
                .contains("public clients")
        );
    }

    /// A CIMD document is fetched from a public destination only, judged by
    /// the outbound policy's address classes (IPv4 carried in IPv6 as the
    /// address it carries); the operator's allow-list does not apply to this
    /// unauthenticated fetch. Nothing is sent to a refused address.
    #[test]
    fn ssrf_ip_matrix() {
        let policy = fetch_policy();
        let blocked = [
            "127.0.0.1",
            "10.0.0.8",
            "172.16.4.2",
            "192.168.1.1",
            "169.254.169.254", // cloud metadata
            "168.63.129.16",   // Azure WireServer
            "100.100.100.200", // Alibaba Cloud metadata
            "100.64.0.1",      // CGNAT
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:5",     // NAT64 of 10.0.0.5
            "64:ff9b::a9fe:a9fe", // NAT64 of 169.254.169.254
            "64:ff9b:1::a00:5",   // local-use NAT64
            "2002:a9fe:a9fe::1",  // 6to4 of 169.254.169.254
            "::169.254.169.254",  // IPv4-compatible
        ];
        for ip in blocked {
            assert!(
                policy.check_ip(ip.parse().unwrap()).is_err(),
                "{ip} should be blocked"
            );
        }
        let allowed = [
            "93.184.216.34",
            "8.8.8.8",
            "2606:2800:220:1:248:1893:25c8:1946",
        ];
        for ip in allowed {
            assert!(
                policy.check_ip(ip.parse().unwrap()).is_ok(),
                "{ip} should be allowed"
            );
        }
    }

    #[tokio::test]
    async fn a_document_at_a_refused_address_is_never_fetched() {
        for url in [
            "https://127.0.0.1/c.json",
            "https://127.1/c.json",
            "https://2130706433/c.json",
            "https://[::1]/c.json",
            "https://[64:ff9b::a00:5]/c.json",
            "https://[64:ff9b::a9fe:a9fe]/c.json",
            "https://[2002:a9fe:a9fe::1]/c.json",
            "https://[::169.254.169.254]/c.json",
            "https://169.254.169.254/latest/meta-data/",
            "https://localhost/c.json",
            "http://cli.example.com/c.json",
        ] {
            assert!(fetch_document(url).await.is_err(), "{url}");
        }
    }

    /// The body is read with the 64 KiB cap as it streams: an answer that
    /// says it is larger is refused before any of it is read, and one that
    /// does not say (chunked) is cut off at the cap, never read to its end.
    #[tokio::test]
    async fn the_document_body_is_read_with_the_cap() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let client = reqwest::Client::new();

        let declared = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(vec![
                b' ';
                MAX_DOC_BYTES
                    + 1
            ]))
            .mount(&declared)
            .await;
        let err = fetch_with(&client, &format!("{}/c.json", declared.uri()))
            .await
            .unwrap_err();
        assert!(err.contains("exceeds"), "{err}");

        // A chunked answer that never ends: the reader stops at the cap.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 1024];
            let _ = sock.read(&mut req).await;
            sock.write_all(
                b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n",
            )
            .await
            .unwrap();
            let chunk = format!("{:x}\r\n{}\r\n", 4096, " ".repeat(4096));
            let mut sent = 0usize;
            while sock.write_all(chunk.as_bytes()).await.is_ok() {
                sent += 4096;
                if sent > 64 * 1024 * 1024 {
                    break;
                }
            }
            sent
        });
        let err = fetch_with(&client, &format!("http://{addr}/c.json"))
            .await
            .unwrap_err();
        assert!(err.contains("exceeds"), "{err}");
        let sent = server.await.unwrap();
        assert!(
            sent < 16 * 1024 * 1024,
            "the reader stopped near the cap; the server sent {sent} bytes"
        );
    }

    #[test]
    fn pkce_s256_round_trip() {
        let verifier = random_token(32);
        let challenge = s256_challenge(&verifier);
        assert!(verify_s256(&verifier, &challenge));
        assert!(!verify_s256("wrong-verifier", &challenge));
        // RFC 7636 appendix B known vector
        assert_eq!(
            s256_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn bridge_state_serde_round_trip() {
        for client in [
            BridgedClient::Cimd {
                cimd_url: "https://cli.example.com/client.json".into(),
                cimd_client_row: "cimd-row".into(),
                idp_client_secret_enc: None,
            },
            BridgedClient::Registered,
        ] {
            let b = BridgeState {
                tenant_id: "t".into(),
                mcp_server_id: "m".into(),
                idp_server_id: "i".into(),
                client_id: "client".into(),
                client,
                client_redirect_uri: "http://127.0.0.1:1/cb".into(),
                client_state: Some("s".into()),
                client_code_challenge: Some("c".into()),
                client_confidential: false,
                gateway_verifier: "v".into(),
                gateway_callback: "https://gw/cb".into(),
                idp_client_id: "idp-client".into(),
                resource: Some("https://gw/v1/proxy/vmcp/vs".into()),
            };
            let round: BridgeState =
                serde_json::from_str(&serde_json::to_string(&b).unwrap()).unwrap();
            assert_eq!(
                serde_json::to_value(&round).unwrap(),
                serde_json::to_value(&b).unwrap()
            );
        }
    }
}
