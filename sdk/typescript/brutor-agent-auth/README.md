# Brutor Agent Control — Agent Auth for Node.js

Workload identity for agents that call Brutor Agent Control, for Node.js. The agent proves who it is
with the credential of the platform it runs on, so no API key is stored in it. It can also prove that
it holds a private key on every request: a token bound to a key pair (DPoP, RFC 9449), or its SPIFFE
X.509-SVID presented over mutual TLS.

**Edition:** Community (works with both editions of Brutor Agent Control)

## What it is

`@brutor-ai/agent-auth` is the Node.js workload-identity helper for Brutor Agent Control.
Documentation: https://docs.brutor.ai

## Requirements

Node.js 22 or later (`engines`; CI builds and tests on Node.js 26); ES modules only. The package
has no dependency: HTTP is Node's own, DPoP uses WebCrypto. The SPIFFE and AWS sources use optional
peer packages you install yourself.

## Install

```bash
npm install @brutor-ai/agent-auth                      # file and GitHub Actions; GCP and Entra
npm install @brutor-ai/agent-auth @grpc/grpc-js        # adds the SPIFFE Workload API, and mutual TLS
npm install @brutor-ai/agent-auth @aws-sdk/credential-providers @smithy/signature-v4   # adds AWS IAM
```

## Usage

```ts
import { WorkloadAuth, WorkloadTokenError } from "@brutor-ai/agent-auth";

const auth = new WorkloadAuth({ audience: "brutor" }); // the issuer's workload audience

const response = await auth.fetch("https://gateway.example.com/v1/proxy/llm/chat/completions", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ model: "gpt-4o-mini", messages: [{ role: "user", content: "Hello" }] }),
});
if (response.status === 401) auth.invalidate(); // the next call fetches a new token
```

`auth.fetch` is the fetch API with the credential headers added to every request. With another
client, `await auth.headers({ method, url })` returns them (`Authorization`, and `X-Tenant-ID` and
`X-Resource-Group` when set). `await auth.token()` returns a token valid now and refreshes it as
needed; `auth.expiresAt` is its expiry in epoch seconds. For a one-liner,
`await workloadToken(options)` keeps one `WorkloadAuth` per distinct set of options for the whole
process.

## Sources

| `source` | Where the token comes from |
|---|---|
| `spiffe` | a JWT-SVID from the SPIFFE Workload API (`SPIFFE_ENDPOINT_SOCKET`; needs `@grpc/grpc-js`) |
| `file` | a projected token file, read again on every refresh (`BRUTOR_WORKLOAD_TOKEN_FILE`) |
| `github_actions` | the job's OIDC token (`permissions: id-token: write`) |
| `gcp` | the metadata server's identity token |
| `entra` | the managed identity's access token (App Service and Functions, else the instance metadata service), for `entraResource` |
| `aws` | a signed `sts:GetCallerIdentity` request from the AWS SDK's default Node credential chain, for the issuer named by `awsServerId` |

With no `source`, the helper reads `BRUTOR_WORKLOAD_SOURCE`, then detects, from the environment only,
SPIFFE, then a token file, then GitHub Actions. It never probes a metadata server: `gcp`, `entra` and
`aws` are always chosen explicitly. Metadata servers are always reached directly, never through a
proxy.

## The token exchange

`entra` and `aws` credentials are accepted only by the gateway's token exchange
(`POST /v1/auth/token`), so for those sources the helper always trades them for a short-lived Brutor
token. For the other sources, `exchange: true` does the same. The exchange needs `gatewayUrl`
(`BRUTOR_GATEWAY_URL`); a refusal throws `WorkloadTokenError` with the gateway's `brutorCode`.

## Proof of possession: DPoP

A bearer token works for whoever holds it. With `dpop: true` the token is bound to a key pair the
helper generates in memory, and every request carries a proof signed with that key, so a copied
token is useless without the key.

```ts
const auth = new WorkloadAuth({ audience: "brutor", dpop: true, gatewayUrl: "https://gateway.example.com" });
const models = await auth.fetch("https://gateway.example.com/v1/proxy/llm/models");
```

- `dpop: true` always uses the token exchange (`exchange: false` with it throws a `TypeError`). The
  exchange request carries a DPoP proof, and the gateway issues a token bound to the key
  (`token_type` `DPoP`, `cnf.jkt` the key's RFC 7638 thumbprint). The helper checks both and refuses
  an unbound token.
- Every request then sends `Authorization: DPoP <token>` and a `DPoP` header: a proof (`typ`
  `dpop+jwt`, ES256, the public key as `jwk`) for this request's method and URL, with a new `jti`,
  the current time as `iat`, `ath` (the hash of the token) and the gateway's latest nonce.
- **One key pair per `WorkloadAuth`**, ES256 (P-256), generated with WebCrypto as a non-extractable
  key. It lives in memory only and is never logged; `util.inspect` shows its thumbprint alone and
  `JSON.stringify` of it throws. `invalidate()` drops the token **and** the key pair; the next
  request exchanges again with a new key. `await auth.dpopJkt()` is the key's thumbprint.

### The URL in each proof (`htu`)

Each proof names the URL it is for: the gateway's **public URL** followed by the request's path,
without query or fragment, normalised as RFC 3986 does (scheme and host in lower case, the default
port removed, percent-escapes of unreserved characters decoded). The public URL is `publicUrl`
(`BRUTOR_GATEWAY_PUBLIC_URL`), by default `gatewayUrl`. Set it when the agent reaches the gateway at
another address than the one the gateway calls its own: for example `gatewayUrl: "http://core:8100"`
inside a Compose network while the gateway's public URL is `https://gateway.example.com`. On the
gateway's mutual-TLS listener, use that listener's public URL. When `gatewayUrl` has a path (a
gateway behind a reverse proxy at `https://proxy.example.com/brutor`), the path of each request below
it is what follows the public URL.

The helper signs requests to the gateway only: a URL on another origin, or outside the gateway's
path, throws a `TypeError` before anything is sent, so the token never leaves for another host. The
token exchange is the helper's own request and is never sent through `fetch` or `headers()`.

### Server nonces

The gateway requires a nonce of its own in every proof. It sends the current one in a `DPoP-Nonce`
header on every answer, and the helper keeps the latest per gateway origin and per audience (the
token exchange and the governed routes have separate nonces). The first request has none yet, so the
gateway answers `use_dpop_nonce` (400 at the token exchange, 401 with
`WWW-Authenticate: DPoP error="use_dpop_nonce"` elsewhere) with a nonce. The helper then sends the
request **once more**, with that nonce and a new proof; the caller never sees the first answer.

That one retry is the only one: a second `use_dpop_nonce` in a row throws `WorkloadTokenError`
(`error` `use_dpop_nonce`, `brutorCode` the gateway's reason). Every other answer is returned as it
is.

**Bodies that are streams.** A `ReadableStream` or async-iterable body is read as it is sent and
cannot be sent twice: on `use_dpop_nonce`, `fetch` throws `WorkloadTokenError` instead, and the nonce
of that answer is kept, so sending the request again succeeds at once. Strings, bytes, `Blob`,
`FormData` and `URLSearchParams` are sent again byte for byte.

**Redirects.** `auth.fetch` never follows a redirect: the 3xx answer is returned, and the
credentials never go to the other location.

### Sending requests yourself

Build the headers per request and pass every answer back with `observe`, which keeps the nonce and
says whether to send once more:

```ts
for (let attempt = 0; attempt < 2; attempt++) {
  const headers = await auth.headers({ method: "POST", url }); // Authorization: DPoP …, DPoP: <proof>
  const response = await fetch(url, { method: "POST", headers, body });
  if (!auth.observe(url, response.status, response.headers, new Uint8Array(await response.arrayBuffer()))) break;
}
```

`await auth.dpopProof(method, url)` returns a proof on its own. With `dpop: true`, `headers()` needs
the method and the URL.

## Mutual TLS with the X.509-SVID

With `mtls: true` the agent presents its SPIFFE X.509-SVID on every connection, from the SPIFFE
Workload API (`spiffeSocket`, `SPIFFE_ENDPOINT_SOCKET`; needs `@grpc/grpc-js`). The certificate is
the credential: without the token exchange and without DPoP, no `Authorization` header is sent.

```ts
await using auth = new WorkloadAuth({
  mtls: true,
  gatewayUrl: "https://gateway.example.com:8443",
  gatewaySpiffeId: "spiffe://example.org/brutor/core",
});
const models = await auth.fetch("https://gateway.example.com:8443/v1/proxy/llm/models");
```

- **In memory only.** The SVID, its private key and the trust bundles arrive on the Workload API's
  stream and are passed to Node's TLS as PEM text: nothing is written to disk.
- `await auth.agent()` is one `https.Agent` for the life of the object: TLS 1.3 at least, the server
  always verified, the host name always checked, no TLS session resumption. When the SVID or the
  trust bundles rotate, the next connection presents the new SVID and trusts the new bundles; idle
  pooled connections are closed, and an authority removed from the bundles is no longer trusted. A
  request's own options cannot weaken it (another CA, `rejectUnauthorized: false`, an older TLS
  version are overridden). `await auth.tlsOptions()` returns the current material
  (`cert`, `key`, `ca`, `minVersion`, `checkServerIdentity`) for any other TLS client; call it again
  after a rotation.
- **Verifying the gateway.** With `gatewayCaFile` (`BRUTOR_GATEWAY_CA_FILE`), the gateway's
  certificate must chain to that file. Without it, to the Workload API's trust bundles: the agent's
  own trust domain and every federated one, kept current. Either way the host name is checked.
  `gatewaySpiffeId` (`BRUTOR_GATEWAY_SPIFFE_ID`) adds an exact check: the gateway's certificate must
  carry that SPIFFE ID as its one URI SAN, checked in the handshake, before any byte of the request.
- **Lifecycle.** The Workload API stream stays open, so a `WorkloadAuth` with `mtls: true` keeps the
  process alive until `await auth.close()`; `await using` closes it at the end of the block. A stream
  that drops is opened again, the last good material staying in use meanwhile.
- With the token exchange as well, the exchange runs over the same mutual-TLS connection.

DPoP and mutual TLS combine: `new WorkloadAuth({ dpop: true, mtls: true, ... })`.

## Configuration

Every option falls back to an environment variable; an explicit empty string means "none".

| Option | Variable |
|---|---|
| `source` | `BRUTOR_WORKLOAD_SOURCE` |
| `gatewayUrl` | `BRUTOR_GATEWAY_URL` |
| `tenantId` | `BRUTOR_TENANT_ID` (sent as `X-Tenant-ID`) |
| `resourceGroup` | `BRUTOR_RESOURCE_GROUP` (sent as `X-Resource-Group`) |
| `tokenFile` | `BRUTOR_WORKLOAD_TOKEN_FILE` |
| `spiffeSocket` | `SPIFFE_ENDPOINT_SOCKET` (`unix:///path` or `tcp://<IP>:<port>`) |
| `entraResource` | `BRUTOR_ENTRA_RESOURCE` |
| `awsServerId` | `BRUTOR_AWS_SERVER_ID` (sent signed as `X-Brutor-Server-Id`) |
| `awsRegion` | `AWS_REGION` (unset: the global STS endpoint) |
| `awsStsFips` | `BRUTOR_AWS_STS_FIPS_ENABLED` (`true` or `false`; unset: false) |
| `publicUrl` | `BRUTOR_GATEWAY_PUBLIC_URL` (read with `dpop: true` only; unset: `gatewayUrl`) |
| `gatewayCaFile` | `BRUTOR_GATEWAY_CA_FILE` (read with `mtls: true` only) |
| `gatewaySpiffeId` | `BRUTOR_GATEWAY_SPIFFE_ID` (read with `mtls: true` only) |
| `timeoutMs` | `BRUTOR_WORKLOAD_TIMEOUT_SECS` (seconds; unset: 10) |

`dpop` and `mtls` (default `false`) are options only. `publicUrl` without `dpop`, or `gatewayCaFile`
or `gatewaySpiffeId` without `mtls`, or an unknown option, throws a `TypeError`. `timeoutMs` (the option wins, else
`BRUTOR_WORKLOAD_TIMEOUT_SECS` in seconds, else 10 000; anything but a positive, finite number is refused) applies to every request the helper makes itself and to the Workload API's first answer.
`env_registry.json` lists every variable the helper reads.

The `aws` request is signed for the region's STS endpoint (`sts.<region>.amazonaws.com`,
`sts.<region>.amazonaws.com.cn` in China, `sts.amazonaws.com` with no region); with `awsStsFips`, for
the region's FIPS endpoint (`sts-fips.<region>.amazonaws.com` in the US regions, the regional
endpoint in GovCloud). AWS has no FIPS STS endpoint elsewhere: there the option is refused when the
`WorkloadAuth` is made.

## Refresh and failure

A token is reused until half its lifetime has passed or 60 seconds remain, whichever comes first.
One refresh runs at a time per `WorkloadAuth`: concurrent calls share it. If a refresh fails while
the current token still has 30 seconds or more, the current token is returned and the next call
tries again; otherwise `WorkloadTokenError` is thrown. An expired token is never returned. The
helper reads the `exp` of each JWT it handles but verifies no signature: the gateway does that.

## Errors

`WorkloadTokenError` carries `error` (the gateway's code, for example `invalid_dpop_proof` or
`use_dpop_nonce`), `brutorCode` (its reason, for example `dpop_htu` or `dpop_nonce_stale`) and
`status` (the HTTP status) when the gateway refused. Options that cannot go together throw a
`TypeError`.

## What is never written anywhere

No token, DPoP proof, private key, signed request or AWS credential appears in a log line, an
`util.inspect`, a `JSON.stringify` or an error message. `util.inspect(auth)` and
`JSON.stringify(auth)` show the source, the subject when known, the expiry and whether DPoP and
mutual TLS are on. Debug lines go to `NODE_DEBUG=brutor-auth`; a failed refresh that keeps the
current token is a process warning (`BRUTOR_AUTH`).

## Development

From `sdk/typescript/brutor-agent-auth` in the Brutor Agent Control repository. The
`sdk-typescript.yml` workflow runs these gates:

```bash
npm ci --ignore-scripts
npm run type-check
npm run lint
npm run build
npm run check:env-registry   # env_registry.json equals the helper's registry
npm run coverage             # the tests (vitest) with coverage
npm run check:pack
npm run check:package        # publint and are-the-types-wrong
npm run check:licences
```

## Documentation

https://docs.brutor.ai/build-an-agent/identity/sdk-typescript/

## Security

See SECURITY.md at the repository root.

## License

Apache License, Version 2.0. See `LICENSE` and `NOTICE`.
