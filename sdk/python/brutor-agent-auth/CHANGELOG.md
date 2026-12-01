# Changelog

## 0.2.0

Proof of possession.

- **DPoP (RFC 9449).** `WorkloadAuth(dpop=True)` binds the exchanged token to an
  ES256 key pair held in memory only and proves the key on every request:
  `Authorization: DPoP <token>` and a `DPoP` proof. The SDK refuses an issued
  token that is not bound to its key. `invalidate()` drops the token and the key
  pair. New: `public_url` (`BRUTOR_GATEWAY_PUBLIC_URL`), the base of each
  proof's `htu`; `dpop_proof(method, url)`; `dpop_jkt`; `observe(url, status,
  headers, body)` for callers who send requests themselves.
- **Server nonces.** The latest `DPoP-Nonce` of each gateway origin and audience
  is kept and sent in every proof. A `use_dpop_nonce` answer is sent once more
  with its nonce and a new proof, the only automatic retry; a second one raises
  `WorkloadTokenError`.
- **Adapters.** `httpx_auth()` (sync and async) and `requests_auth()` sign every
  request; `requests_adapter()` makes requests' connections with the mTLS
  context. Neither library is a dependency. A request body that is a stream is
  never sent twice. The adapters sign requests to the gateway only.
- **Mutual TLS.** `WorkloadAuth(mtls=True)` presents the SPIFFE X.509-SVID:
  `ssl_context()` (TLS 1.3, follows SVID and trust bundle rotation, cannot be
  weakened). The gateway is verified against `gateway_ca_file`
  (`BRUTOR_GATEWAY_CA_FILE`) or the Workload API's trust bundles, with an
  optional exact SPIFFE ID check, `gateway_spiffe_id`
  (`BRUTOR_GATEWAY_SPIFFE_ID`). Without the exchange and DPoP, no
  `Authorization` header is sent. `close()` and the context manager remove the
  private files; so does exit.
- **Extras.** New `pop` (`cryptography>=42,<51`). The `spiffe` extra also serves
  mutual TLS.
- `headers()` takes the request's method and URL (both required with DPoP).
- A `WorkloadAuth` cannot be pickled or copied.

## 0.1.0

First release: workload tokens from SPIFFE, a projected token file, GitHub
Actions, GCP, Microsoft Entra and AWS IAM, and the gateway's token exchange.
