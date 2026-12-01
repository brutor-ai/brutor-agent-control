# Changelog

## 0.2.0

First release, at the feature level of the Python helper `brutor-agent-auth` 0.2.0.

- `BRUTOR_WORKLOAD_TIMEOUT_SECS` sets the request timeout in seconds (the `Timeout` option wins, else 10 seconds); a value that is not positive and finite is refused.
- **Brutor.AgentAuth**: `WorkloadAuth`, a workload token from a projected token file, GitHub
  Actions, GCP or Microsoft Entra, and the gateway's token exchange; refresh at half the lifetime or
  60 seconds left, one fetch at a time, the current token kept on a failed refresh with 30 seconds
  left, never an expired token. DPoP (RFC 9449): an ES256 key pair held in memory, a proof on every
  request, the gateway's nonces, the one `use_dpop_nonce` retry. `CreateHandler()` signs every
  request to the gateway and refuses any other URI. `IBrutorAuth` for clients of the gateway.
- **Brutor.AgentAuth.Spiffe**: the SPIFFE Workload API over gRPC: the `spiffe` source (a JWT-SVID)
  and mutual TLS with the X.509-SVID (TLS 1.3, in memory, rotation, the gateway verified against the
  Workload API's bundles or a CA file and optionally its SPIFFE ID). On Windows the SVID's key also
  goes into a temporary key container of the user's key store, which SChannel needs for the
  handshake; it is deleted when the SVID is replaced or the `WorkloadAuth` disposed.
  `GetClientCertificateAsync()` returns a copy the caller owns.
- **Brutor.AgentAuth.Aws**: the `aws` source, a SigV4-signed `sts:GetCallerIdentity` request from
  the AWS SDK's default credential chain.
