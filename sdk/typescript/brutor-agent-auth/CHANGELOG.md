# Changelog

## 0.2.0

First release, at the feature level of the Python helper `brutor-agent-auth` 0.2.0.

- **Workload tokens** from the SPIFFE Workload API (a JWT-SVID), a projected token file, GitHub
  Actions, GCP, Microsoft Entra and AWS IAM, and the gateway's token exchange.
- **Refresh**: a token is reused until half its lifetime has passed or 60 seconds remain; one fetch
  at a time; a failed refresh with 30 seconds or more left keeps the current token; an expired token
  is never returned.
- **DPoP (RFC 9449)**: `dpop: true` binds the exchanged token to an ES256 key pair held in memory
  (a non-extractable WebCrypto key) and proves the key on every request. The server nonces of each
  gateway origin and audience are kept; a `use_dpop_nonce` answer is sent once more with its nonce
  and a new proof, the only automatic retry. `publicUrl`, `dpopProof()`, `dpopJkt()` and
  `observe()` for callers who send requests themselves.
- **Mutual TLS**: `mtls: true` presents the SPIFFE X.509-SVID, held in memory and never written to
  disk, on every connection made with `fetch()`, `agent()` (one long-lived `https.Agent` that follows
  SVID and trust bundle rotation) or `tlsOptions()`. TLS 1.3 at least; the gateway verified against
  `gatewayCaFile` or the Workload API's trust bundles, optionally pinned to `gatewaySpiffeId`.
- `auth.fetch()` signs every request to the gateway and refuses any other URL.
