# Brutor Agent Control — Core Gateway

The enforcement plane of Brutor Agent Control: a Rust/Axum gateway for LLM, MCP, A2A and agent skill traffic.

**Edition:** both (this directory is the Community Edition; the Enterprise Edition is a second workspace in `enterprise/`)

## What it is

The Core Gateway carries all runtime traffic (LLM, MCP, A2A, agent skills, the OAuth proxy) and
applies, per request, the configuration the Control Plane (Python) wrote to the shared
PostgreSQL database: who may call what, guardrails, limits and budgets, approvals, the audit
trail and its sealed evidence. It never writes configuration and never alters the schema.
Documentation for users and operators is at <https://docs.brutor.ai>.

The root crate (`brutor-gateway-core`) is the Community Edition (Apache-2.0). The Enterprise
Edition composes nine further extensions onto the same gateway (see "Editions"); nothing in
the Community crate depends on it, and a Community build works with `enterprise/` deleted.

## Requirements

- **Rust 1.100.0**, pinned in `rust-toolchain.toml` (rustup installs it on the first build; the
  Dockerfile's `rust:` tag matches it).
- **PostgreSQL 16** holding the schema the Control Plane created. The gateway does not run
  migrations: start the Control Plane against the database first.
- **Redis, or Valkey.** Required. Every usage limit (quotas, budgets, rates, run and session
  caps, in-flight slots) is admitted on shared counters there, and configuration changes reach
  the gateway over Redis pub/sub. Without `REDIS_URL`, or without a Redis that answers there,
  the gateway refuses to start.
- The same `ENCRYPTION_KEY` as the Control Plane. The gateway holds no shared token secret:
  administrator and Portal sessions are ES256 tokens verified with the session issuers' public
  keys, read from the database.

No licence key, no Qdrant and no object store are needed by the Community gateway.

## Quick start

From a checkout to a running gateway and a first call, against a PostgreSQL and a Redis on your
machine (the Control Plane runs once first, to create the database):
[`docs/getting-started-guide.md`](docs/getting-started-guide.md). To use the product rather than
work on the gateway, start the Community package: <https://docs.brutor.ai/installation/quickstart/>.

```bash
cargo build                              # Community gateway, debug
cargo run --bin brutor-gateway-core      # serves on :8100 by default; needs DATABASE_URL, REDIS_URL,
                                         # ENCRYPTION_KEY, and BRUTOR_AUDIT_WAL_DIR (a writable
                                         # directory) under the default audit loss policy, fail_closed
cargo build --release --locked --bin brutor-gateway-core
docker build -t ghcr.io/brutor-ai/brutor-agent-control-core-gateway:dev .   # the Community image; takes no build secret
```

```bash
curl -s localhost:8100/health                                    # {"status":"healthy"}, no credential needed
curl -s localhost:8100/v1/auth/info                              # {"edition":"community"}, no credential needed
curl -s -H "Authorization: Bearer $KEY" localhost:8100/v1/version   # version and edition: any valid credential
```

## Configuration

Read from the environment, once, at start; a `.env` file in the working directory is loaded
first (`.env.example` is a starting point). Every variable the Community gateway reads is
defined once, in `src/env_vars.rs` (the registry), and nothing reads the environment any other
way. The table below, `.env.example` and `--print-env` are generated from it (the same reference is at <https://docs.brutor.ai/installation/configuration/>):

```bash
cargo run --bin brutor-gateway-core -- --print-env    # the registry as JSON; reads no variable
UPDATE_ENV_DOCS=1 cargo test --test env_registry      # rewrites this table and .env.example
```

The start is refused, with one line per variable and never a value, when:

- a required variable is not set;
- a value is not of its variable's type (a number that is not one, a boolean that is not one of
  `true`, `false`, `1`, `0`, `yes`, `no`, `on`, `off`, a variable of those types set to
  nothing), is out of range or is not one of the accepted values. Nothing falls back to a
  default;
- a retired name is set (the second table): the line says what to set instead, or why the
  variable was removed. There are no aliases.

A `BRUTOR_*` variable that is set and that this gateway does not read (a misspelt name, a
variable of another service or of the Enterprise Edition) does not refuse the start: it is
named in one warning in the log. The names a container platform gives every pod for a service
called `brutor-…` (`…_SERVICE_HOST`, `…_PORT_8100_TCP_ADDR`) are left out of it.

The variables only the Enterprise Edition reads are not here: they are in the Enterprise gateway's own README (`enterprise/`, not part of the Community tree). The
developer benchmark tool's `BENCHMARK_*` variables are in `benches/README.md`.

<!-- env-registry:begin (generated from src/env_vars.rs) -->

| Variable | Type | Default | Edition | Description | Accepted | Example |
|---|---|---|---|---|---|---|
| `DATABASE_URL` (secret) | url | **required** | both | PostgreSQL connection string of the database the Control Plane created and migrated. The gateway reads its configuration there and never alters the schema. | a postgresql:// URL | `postgresql://<user>:<password>@localhost:5432/<database>` |
| `REDIS_URL` (secret) | url | **required** | both | Redis (or Valkey) the gateway enforces every usage limit on and listens on for cache invalidation from the Control Plane. The gateway does not start without it. The Control Plane must use the same Redis. rediss:// connects with TLS, verified against the system's root certificates. Run it with maxmemory-policy noeviction: an evicted counter silently resets its limit, and the gateway is not ready on any other policy. | a redis:// or rediss:// URL | `redis://<host>:6379/0` |
| `BRUTOR_REDIS_MAXMEMORY_POLICY` | string | none | both | The maxmemory-policy of the Redis at REDIS_URL, as the operator states it, for a managed Redis that refuses CONFIG GET (ElastiCache, Memorystore, Azure Cache): set it to noeviction once you have confirmed the server runs so. The gateway reads the policy itself where the server lets it, and the policy the server reports wins over this statement. Unless the policy is noeviction, read or stated, the gateway is not ready (/ready answers 503) and /health says why. | a Redis maxmemory-policy; only noeviction makes the gateway ready | `noeviction` |
| `BRUTOR_LIMITS_WITHOUT_REDIS` | string | `refuse` | both | What a gateway replica does with the calls whose usage limits it must admit while the Redis at REDIS_URL cannot be reached. refuse: they are refused with 503 (limits_unavailable), /ready answers 503 and a critical system alert is raised. divide_by_replicas: each replica admits them on its own, against the headroom it last saw on each shared counter divided by the number of live replicas (a counter it never saw starts from the durable ledgers, usage_logs for a quota and the audit trail for a run's limits; one no ledger read knows is refused); /ready answers 200 with status degraded, every audit row so admitted carries pre_action_state.limits_store, and the alert is raised too. Either way the shared counters are used again at Redis's first answer. | refuse or divide_by_replicas | `refuse` |
| `BRUTOR_EXTRA_CA_FILE` | path | none | both | PEM file of one or more certificate authorities trusted in addition to the system's root certificates, by every outbound TLS connection the gateway makes itself: Redis (a rediss:// REDIS_URL), identity providers' JWKS and OIDC discovery, MCP servers, models, webhooks, witnesses, the skill runner, the media store on S3 or an S3-compatible store, the OTLP collector of an https OTEL_EXPORTER_OTLP_ENDPOINT and, in the Enterprise Edition, Qdrant. The packages (and the Enterprise Edition's Helm chart) set it to the CA they make per installation, which signs their Valkey's certificate (and the SPIRE OIDC Discovery Provider's), followed by the operator's own. Unset: the system's roots only. Refused when the file holds no certificate. | a path to a PEM file with one or more certificates | `/run/brutor/ca/ca.crt` |
| `ENCRYPTION_KEY` (secret) | string | **required** | both | Decrypts the credentials the Control Plane stored (provider keys, OAuth tokens, client secrets) and keys the gateway's own derived secrets. Must equal the Control Plane's ENCRYPTION_KEY. A value from an example file is refused. | at least 32 characters, not a placeholder | `<output of: openssl rand -hex 32>` |
| `BRUTOR_KEYRING_RELOAD_SECS` | integer | `30` | both | How often the gateway reads the key table (keyring_versions) again to pick up a key rotation. A staged key version activates at least 300 seconds after it is staged, which covers two intervals of every component. | a whole number of seconds, 1 to 120 | `30` |
| `BRUTOR_KEYRING_REENCRYPT_SECS` | integer | `300` | both | How often the gateway re-encrypts the stored values it writes that are not under the encrypting key version (one process of the installation at a time, the Control Plane's re-encryption job included). | a whole number of seconds, 1 or more | `300` |
| `BRUTOR_KEYRING_BACKEND` | string | `local` | both | The key backend that wraps the keyring's root keys: new key versions and re- wraps go under it. local derives the key-encryption key from ENCRYPTION_KEY in the process; aws-kms, gcp-kms, azure-key-vault, vault-transit and pkcs11 keep it in AWS KMS, Google Cloud KMS, Azure Key Vault or Managed HSM, HashiCorp Vault Transit or a PKCS#11 token (an HSM), where it never leaves. The backend named must be configured (its key variable set). Every component of an installation sets the same backends. | local, aws-kms, gcp-kms, azure-key-vault, vault-transit or pkcs11 | `aws-kms` |
| `BRUTOR_KEYRING_REQUIRE_HSM_ENABLED` | boolean | `false` | both | Refuse the start when a configured provider backend's key is not in a hardware security module (a Cloud KMS SOFTWARE key, a Key Vault RSA key, a Vault Transit key, a software PKCS#11 slot). Needs a provider backend. | true, false, 1, 0, yes, no, on, off | `true` |
| `BRUTOR_KEYRING_BACKEND_HEALTH_SECS` | integer | `60` | both | Advanced. How often each configured key backend is checked (its key answers, is enabled and fit, and a probe value wraps and unwraps). The result is shown under Settings, Keys and in the health report; a backend that is down stops a key rotation, never a request. | a whole number of seconds, 10 to 3600 | `60` |
| `BRUTOR_KEYRING_AWS_KMS_KEY_ID` | string | none | both | The AWS KMS key that wraps the keyring's roots: a key ARN, an alias ARN, a key id or alias/&lt;name&gt; (a symmetric ENCRYPT_DECRYPT key). Set: the aws-kms backend is configured. Credentials: the AWS SDK's chain (environment, profile, web identity, the ECS task role, the instance role). | a key ARN, alias ARN, key id or alias/&lt;name&gt; | `arn:aws:kms:eu-west-1:123456789012:alias/brutor-keyring` |
| `BRUTOR_KEYRING_AWS_KMS_REGION` | string | none | both | The region of the AWS KMS key. Unset: the region of the key's ARN, else the AWS SDK's region. | a region name | `eu-west-1` |
| `BRUTOR_KEYRING_AWS_KMS_ENDPOINT` | url | none | both | Advanced. The AWS KMS endpoint (a VPC endpoint, a FIPS endpoint). Unset: the region's public endpoint. | an http:// or https:// URL | `https://kms-fips.eu-west-1.amazonaws.com` |
| `BRUTOR_KEYRING_AWS_KMS_PREVIOUS_KEYS` | list | none | both | Key ARNs the aws-kms backend still unwraps under, besides its key: the keys roots were wrapped under before a move to another key, until the re-wrap is done. A key not listed (and not the configured one) is refused. | comma-separated key ARNs | `arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab` |
| `BRUTOR_KEYRING_GCP_KMS_KEY` | string | none | both | The Google Cloud KMS key that wraps the keyring's roots: projects/&lt;project&gt;/locations/&lt;location&gt;/keyRings/&lt;ring&gt;/cryptoKeys/&lt;key&gt; (purpose ENCRYPT_DECRYPT; protection level HSM keeps it in Cloud HSM). Set: the gcp-kms backend is configured. | a CryptoKey resource name | `projects/acme/locations/europe-west1/keyRings/brutor/cryptoKeys/keyring` |
| `BRUTOR_KEYRING_GCP_KMS_ENDPOINT` | url | `https://cloudkms.googleapis.com` | both | Advanced. The Cloud KMS endpoint (a Private Service Connect endpoint, a regional endpoint). | an http:// or https:// URL | `https://cloudkms.googleapis.com` |
| `BRUTOR_KEYRING_GCP_CREDENTIALS_FILE` | path | none | both | The Google credentials file of the gcp-kms backend: a service account key, an authorized user, or an external account (workload identity federation, with a file- or URL-sourced subject token). Unset: the metadata server (GCE, GKE workload identity, Cloud Run). | a readable file | `/run/secrets/gcp-kms-credentials.json` |
| `BRUTOR_KEYRING_GCP_KMS_PREVIOUS_KEYS` | list | none | both | CryptoKey resource names the gcp-kms backend still unwraps under, besides its key, until a re-wrap to the new key is done. | comma-separated CryptoKey resource names | `projects/acme/locations/europe-west1/keyRings/brutor/cryptoKeys/keyring-2025` |
| `BRUTOR_KEYRING_AZURE_KEY_ID` | url | none | both | The Azure Key Vault or Managed HSM key that wraps the keyring's roots: https://&lt;vault&gt;/keys/&lt;name&gt;, optionally with /&lt;version&gt; (an RSA or RSA-HSM key permitting wrapKey and unwrapKey). Without a version, new wraps use the key's current version. Set: the azure-key-vault backend is configured. | https://&lt;vault&gt;/keys/&lt;name&gt;[/&lt;version&gt;] | `https://acme-brutor.vault.azure.net/keys/keyring` |
| `BRUTOR_KEYRING_AZURE_TENANT_ID` | string | none | both | The Entra ID tenant of the azure-key-vault backend's client secret, certificate or federated token. A managed identity needs none. | a tenant id | `00000000-0000-0000-0000-000000000000` |
| `BRUTOR_KEYRING_AZURE_CLIENT_ID` | string | none | both | The Entra ID application (client) id of the azure-key-vault backend; with a managed identity, the client id of a user-assigned identity (unset: the system-assigned one). | a client id | `00000000-0000-0000-0000-000000000000` |
| `BRUTOR_KEYRING_AZURE_CLIENT_SECRET` (secret) | string | none | both | The client secret of the azure-key-vault backend's application. One of this, BRUTOR_KEYRING_AZURE_CLIENT_CERTIFICATE_FILE or BRUTOR_KEYRING_AZURE_FEDERATED_TOKEN_FILE; none of them: the managed identity. | the application's client secret | `<client secret>` |
| `BRUTOR_KEYRING_AZURE_CLIENT_CERTIFICATE_FILE` | path | none | both | A PEM file with the application's certificate and its RSA private key: the azure-key-vault backend signs in with a client assertion. | a readable PEM file | `/run/secrets/azure-kv-client.pem` |
| `BRUTOR_KEYRING_AZURE_FEDERATED_TOKEN_FILE` | path | none | both | A token file the platform keeps current (AKS workload identity): the azure- key-vault backend signs in with it as a federated credential. Read at every sign-in. | a file path | `/var/run/secrets/azure/tokens/azure-identity-token` |
| `BRUTOR_KEYRING_AZURE_AUTHORITY_HOST` | url | `https://login.microsoftonline.com` | both | Advanced. The Entra ID authority (a sovereign cloud's: https://login.microsoftonline.us, https://login.chinacloudapi.cn). | an https:// URL | `https://login.microsoftonline.com` |
| `BRUTOR_KEYRING_AZURE_PREVIOUS_KEYS` | list | none | both | Key URLs the azure-key-vault backend still unwraps under, besides its key, until a re-wrap to the new key is done. Every version of a listed key without a version is trusted. | comma-separated key URLs | `https://acme-brutor.vault.azure.net/keys/keyring-2025` |
| `BRUTOR_KEYRING_VAULT_ADDR` | url | none | both | The HashiCorp Vault (or OpenBao) server of the vault-transit backend. | an http:// or https:// URL | `https://vault.internal:8200` |
| `BRUTOR_KEYRING_VAULT_NAMESPACE` | string | none | both | The Vault Enterprise namespace of the vault-transit backend. Unset: none. | a namespace path | `brutor` |
| `BRUTOR_KEYRING_VAULT_TRANSIT_MOUNT` | string | `transit` | both | The mount path of the Transit secrets engine. | a mount path | `transit` |
| `BRUTOR_KEYRING_VAULT_TRANSIT_KEY` | string | none | both | The Transit key that wraps the keyring's roots: an aes256-gcm96, aes128-gcm96 or chacha20-poly1305 key that is not exportable (or a Vault Enterprise managed key, in an HSM). Set: the vault-transit backend is configured. | a key name | `brutor-keyring` |
| `BRUTOR_KEYRING_VAULT_TOKEN` (secret) | string | none | both | A Vault token for the vault-transit backend. Exactly one way to log in: this, BRUTOR_KEYRING_VAULT_TOKEN_FILE, AppRole (BRUTOR_KEYRING_VAULT_APPROLE_ROLE_ID) or Kubernetes (BRUTOR_KEYRING_VAULT_KUBERNETES_ROLE). | a Vault token | `<vault token>` |
| `BRUTOR_KEYRING_VAULT_TOKEN_FILE` | path | none | both | A file holding a Vault token another process keeps current (Vault Agent's sink); read again at every log-in. | a file path | `/vault/secrets/token` |
| `BRUTOR_KEYRING_VAULT_APPROLE_ROLE_ID` | string | none | both | The AppRole role id the vault-transit backend logs in with (with BRUTOR_KEYRING_VAULT_APPROLE_SECRET_ID_FILE). | a role id | `00000000-0000-0000-0000-000000000000` |
| `BRUTOR_KEYRING_VAULT_APPROLE_SECRET_ID_FILE` | path | none | both | A file holding the AppRole secret id; read at every log-in. | a readable file | `/run/secrets/vault-secret-id` |
| `BRUTOR_KEYRING_VAULT_KUBERNETES_ROLE` | string | none | both | The Vault Kubernetes auth role the vault-transit backend logs in with, presenting the pod's service account token. | a role name | `brutor` |
| `BRUTOR_KEYRING_VAULT_KUBERNETES_TOKEN_FILE` | path | `/var/run/secrets/kubernetes.io/serviceaccount/token` | both | Advanced. The service account token the Kubernetes log-in presents. | a file path | `/var/run/secrets/kubernetes.io/serviceaccount/token` |
| `BRUTOR_KEYRING_VAULT_AUTH_MOUNT` | string | none | both | Advanced. The mount path of the AppRole or Kubernetes auth method. Unset: approle or kubernetes. | a mount path | `kubernetes-prod` |
| `BRUTOR_KEYRING_VAULT_PREVIOUS_KEYS` | list | none | both | Transit keys (&lt;mount&gt;/keys/&lt;name&gt;) the vault-transit backend still unwraps under, besides its key, until a re-wrap to the new key is done. A rotation of the same Transit key needs no entry. | comma-separated &lt;mount&gt;/keys/&lt;name&gt; | `transit/keys/brutor-keyring-2025` |
| `BRUTOR_KEYRING_PKCS11_MODULE` | path | none | both | The PKCS#11 module (a shared library) of the pkcs11 backend's token: the HSM vendor's, or SoftHSM's. | a readable file | `/usr/lib/softhsm/libsofthsm2.so` |
| `BRUTOR_KEYRING_PKCS11_KEY` | string | none | both | The AES key on the token that wraps the keyring's roots, as a PKCS#11 URI with the token's label and the object's label or id. The key must be sensitive and not extractable. Set: the pkcs11 backend is configured. | pkcs11:token=&lt;label&gt;;object=&lt;label&gt;[;id=&lt;hex&gt;] | `pkcs11:token=brutor;object=keyring` |
| `BRUTOR_KEYRING_PKCS11_PIN` (secret) | string | none | both | The token's user PIN. One of this or BRUTOR_KEYRING_PKCS11_PIN_FILE. | the user PIN | `<user PIN>` |
| `BRUTOR_KEYRING_PKCS11_PIN_FILE` | path | none | both | A file holding the token's user PIN. | a readable file | `/run/secrets/pkcs11-pin` |
| `BRUTOR_KEYRING_PKCS11_PREVIOUS_KEYS` | list | none | both | PKCS#11 URIs of keys on the same token the pkcs11 backend still unwraps under, besides its key, until a re-wrap to the new key is done. | comma-separated PKCS#11 URIs | `pkcs11:token=brutor;object=keyring-2025` |
| `BRUTOR_GATEWAY_LISTEN_ADDR` | socket_addr | `0.0.0.0:8100` | both | Address the gateway's HTTP server binds: every /v1 route. The Control Plane and the workers reach the gateway at this address. | host:port | `127.0.0.1:8100` |
| `BRUTOR_GATEWAY_STOP_GRACE_SECS` | integer | `120` | both | How long the gateway takes at most to stop, in seconds, from the stop signal (SIGTERM) on. It takes no new connection, lets the calls in progress finish for all but the last 30 seconds, and uses those to write the audit and usage rows it still holds in memory. A call still open then is cut, and recorded as interrupted by the next start. With nothing in progress it stops at once. Whatever stops the process must wait as long: the packages give the container the same value (stop_grace_period), the Helm chart the pod (terminationGracePeriodSeconds). Raise it when calls run longer. | a whole number from 40 to 3600 | `600` |
| `BRUTOR_GATEWAY_PUBLIC_URL` | url | none | both | URL at which browsers and agents reach the gateway: the base of the OAuth metadata, redirect URIs and the MCP endpoints it advertises. Unset: http://localhost:&lt;port of BRUTOR_GATEWAY_LISTEN_ADDR&gt;. | an http:// or https:// URL | `https://gateway.example.com` |
| `BRUTOR_CORS_ORIGINS` | list | **required** | both | The installation's own browser pages (the Portal, the Admin Console): the origins that may call every route cross-origin with the browser's cookies. Any other origin may read only the protocol routes, without cookies. The Control Plane reads the same variable. No default. | comma-separated origins: http:// or https://, a lower-case host, an optional port, no path (not even /), no wildcard | `https://admin.example.com,https://portal.example.com` |
| `BRUTOR_TRUSTED_PROXIES` | list | none | both | Reverse proxies whose X-Forwarded-For is believed. A request's client IP (audit rows, the request log, run and agent identities) is the connecting address unless that address is listed; then it is the right-most X-Forwarded-For address that is not itself listed. Forwarded and X-Real-IP are never read, and no URL is built from a request: OAuth metadata and redirect URIs come from BRUTOR_GATEWAY_PUBLIC_URL. Unset: no forwarded header is believed, and behind a reverse proxy its address is recorded. The Control Plane reads the same variable. | comma-separated IP addresses and CIDR ranges (no host names, no *) | `10.0.0.0/8,192.168.1.10` |
| `BRUTOR_TRUSTED_PROXIES_STRICT_ENABLED` | boolean | `false` | both | Refuse, with 400 forwarded_header_from_untrusted_peer, a request that carries a forwarded header (X-Forwarded-For, Forwarded, X-Real-IP, True-Client-IP, CF-Connecting-IP, X-Forwarded-Client-Cert) from a connecting address that is not in BRUTOR_TRUSTED_PROXIES, instead of recording that address as the caller. Off: such a request is served, counted in brutor_forwarded_headers_untrusted_peer_total and raised as an Identity item in the Assurance Inbox. Leave it off where callers reach the gateway directly through proxies of their own. The Control Plane reads the same variable. | true, false, 1, 0, yes, no, on, off | `true` |
| `BRUTOR_GATEWAY_MTLS_LISTEN_ADDR` | socket_addr | none | both | Address of the mutual-TLS listener: every /v1 route, a client certificate (a workload's X.509-SVID) required in a TLS 1.3 handshake. Unset: no such listener, and nothing of it runs. | host:port | `0.0.0.0:8443` |
| `BRUTOR_GATEWAY_MTLS_CERT_FILE` | path | none | both | PEM certificate chain (leaf first) the mTLS listener presents. Required with BRUTOR_GATEWAY_MTLS_LISTEN_ADDR, refused without it. Re-read when the file changes (looked at every 60 s); a change that does not parse keeps the current certificate. | a path to a readable PEM file | `/run/brutor/tls/svid.pem` |
| `BRUTOR_GATEWAY_MTLS_KEY_FILE` | path | none | both | PEM private key (PKCS#8, SEC1 or PKCS#1) of BRUTOR_GATEWAY_MTLS_CERT_FILE's leaf. Required with BRUTOR_GATEWAY_MTLS_LISTEN_ADDR. The file is a secret; its path is not. Re-read with the certificate. | a path to a readable PEM file | `/run/brutor/tls/svid_key.pem` |
| `BRUTOR_GATEWAY_MTLS_PUBLIC_URL` | url | none | both | URL at which agents reach the mTLS listener: the base of the DPoP htu of requests on it. Must be https. Unset: https://localhost:&lt;port of BRUTOR_GATEWAY_MTLS_LISTEN_ADDR&gt;. Refused without the listen address. | an https:// URL | `https://gateway.example.com:8443` |
| `BRUTOR_GATEWAY_MTLS_HANDSHAKE_TIMEOUT_MS` | integer | `10000` | both | Advanced. A TLS handshake of the mTLS or proxy listener not finished in this many milliseconds is dropped. Read and checked even when no TLS listener is configured. | a whole number from 1000 to 60000 | `15000` |
| `BRUTOR_GATEWAY_MTLS_MAX_HANDSHAKES_IN_FLIGHT` | integer | `512` | both | Advanced. TLS handshakes in progress per TLS listener (mTLS and proxy, each its own); a TCP connection over it is closed at once. Read and checked even when no TLS listener is configured. | a whole number from 16 to 65536 | `1024` |
| `BRUTOR_GATEWAY_MTLS_MAX_CONNECTIONS` | integer | `10000` | both | Advanced. Established TLS connections per TLS listener (mTLS and proxy, each its own); a new TCP connection over it is closed at once. Read and checked even when no TLS listener is configured. | a whole number from 64 to 1000000 | `20000` |
| `BRUTOR_GATEWAY_MTLS_MAX_CHAIN_CERTIFICATES` | integer | `5` | both | Advanced. Certificates a client may present in a TLS handshake (leaf and intermediates, a presented root counted); a longer chain fails the handshake. A forwarded certificate chain is held to the same limit. Read and checked even when no TLS listener is configured. | a whole number from 2 to 10 | `4` |
| `BRUTOR_GATEWAY_MTLS_MAX_CERTIFICATE_BYTES` | integer | `16384` | both | Advanced. DER size in bytes of one presented client certificate; a larger one fails the handshake. A forwarded chain is held to the same limit. Read and checked even when no TLS listener is configured. | a whole number from 4096 to 65536 | `8192` |
| `BRUTOR_GATEWAY_MTLS_MAX_CHAIN_BYTES` | integer | `49152` | both | Advanced. DER size in bytes of a presented client certificate chain; must be at least BRUTOR_GATEWAY_MTLS_MAX_CERTIFICATE_BYTES. A forwarded chain is held to the same limit. Read and checked even when no TLS listener is configured. | a whole number from 8192 to 196608 | `32768` |
| `BRUTOR_GATEWAY_PROXY_LISTEN_ADDR` | socket_addr | none | both | Address of the gateway's proxy listener: every /v1 route, over TLS 1.3, for a terminating proxy that presents a pinned client certificate (BRUTOR_GATEWAY_PROXY_CLIENT_IDS_FILE). The only listener where a forwarded client certificate is read. Unset: no such listener; set, BRUTOR_FORWARDED_CLIENT_CERT must not be off. | host:port | `0.0.0.0:8445` |
| `BRUTOR_GATEWAY_PROXY_CERT_FILE` | path | none | both | PEM certificate chain (leaf first) the gateway's proxy listener presents to the terminating proxy. Required with BRUTOR_GATEWAY_PROXY_LISTEN_ADDR, refused without it. Re-read when the file changes (looked at every 60 s). | a path to a readable PEM file | `/run/brutor/tls/proxy-listener.pem` |
| `BRUTOR_GATEWAY_PROXY_KEY_FILE` | path | none | both | PEM private key of BRUTOR_GATEWAY_PROXY_CERT_FILE's leaf. Required with BRUTOR_GATEWAY_PROXY_LISTEN_ADDR. The file is a secret; its path is not. | a path to a readable PEM file | `/run/brutor/tls/proxy-listener_key.pem` |
| `BRUTOR_GATEWAY_PROXY_CLIENT_CA_FILE` | path | none | both | PEM file of 1 to 50 CA certificates the proxies' client certificates must chain to (client authentication). Required with BRUTOR_GATEWAY_PROXY_LISTEN_ADDR. Re-read when the file changes (looked at every 60 s); a change that does not parse keeps the previous set. | a path to a readable PEM file of CA certificates | `/run/brutor/tls/proxy-ca.pem` |
| `BRUTOR_GATEWAY_PROXY_CLIENT_IDS_FILE` | path | none | both | File of the proxies the gateway's proxy listener accepts, by their client certificate: one pin per line, uri:&lt;URI SAN&gt;, dns:&lt;DNS SAN, lower case&gt; or x5t#S256:&lt;base64url SHA-256 of the certificate&gt;; blank lines and lines starting with # are ignored; 1 to 256 pins. A certificate that chains to BRUTOR_GATEWAY_PROXY_CLIENT_CA_FILE but matches none fails the handshake. Required with BRUTOR_GATEWAY_PROXY_LISTEN_ADDR. Re-read when the file changes (looked at every 60 s): new handshakes use the new pins, and an open connection whose proxy is no longer pinned has its next request refused and is closed; a change that does not parse keeps the current pins. | a path to a readable file of pins, one per line | `/run/brutor/tls/proxy-pins.txt` |
| `BRUTOR_FORWARDED_CLIENT_CERT` | string | `off` | both | Which forwarded client-certificate header is believed: off (none) or envoy (X-Forwarded-Client-Cert, which the terminating proxy must strip from clients and set). Honoured only on the gateway's proxy listener (BRUTOR_GATEWAY_PROXY_LISTEN_ADDR), from a pinned proxy whose address is in BRUTOR_TRUSTED_PROXIES, while the forwarded-certificate self-test passes; ignored on every other listener. envoy needs the gateway's proxy listener and BRUTOR_TRUSTED_PROXIES. | off or envoy | `envoy` |
| `BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_URL` | url | none | both | Where the forwarded-certificate self-test enters the terminating proxy: a URL that reaches this gateway through the terminating proxy and the gateway's proxy listener. Unset: BRUTOR_GATEWAY_PUBLIC_URL. Refused while BRUTOR_FORWARDED_CLIENT_CERT is off. | an http:// or https:// URL | `https://envoy.internal:8443` |
| `BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_CERT_FILE` | path | none | both | PEM client certificate the forwarded-certificate self-test presents to the proxy; the self-test passes only when that proxy forwards exactly it in place of a forged header. Unset: the mTLS listener's server certificate when that listener is configured; with neither, BRUTOR_FORWARDED_CLIENT_CERT=envoy is refused. Needs BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_KEY_FILE. | a path to a readable PEM file | `/run/brutor/tls/self-test.pem` |
| `BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_KEY_FILE` | path | none | both | PEM private key of BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_CERT_FILE; set both or neither. The file is a secret; its path is not. | a path to a readable PEM file | `/run/brutor/tls/self-test_key.pem` |
| `BRUTOR_AWS_STS_PARTITIONS` | list | `aws` | both | The AWS partitions whose STS endpoints the token exchange sends signed GetCallerIdentity requests to: aws (commercial), aws-us-gov (GovCloud), aws-cn (China). A request signed for an endpoint of another partition is refused with aws_sts_endpoint_not_allowed, and the caller's role must be of the endpoint's partition. | comma-separated AWS partitions: aws, aws-us-gov, aws-cn | `aws,aws-us-gov` |
| `BRUTOR_AWS_STS_FIPS_ENABLED` | boolean | `false` | both | Accept only FIPS STS endpoints: sts-fips.&lt;region&gt;.amazonaws.com in the commercial partition, the regional endpoints in GovCloud. China has none, so BRUTOR_AWS_STS_PARTITIONS may not be aws-cn alone. | true, false, 1, 0, yes, no, on, off | `true` |
| `BRUTOR_AWS_STS_MAX_IN_FLIGHT` | integer | `16` | both | Advanced. The most STS calls the token exchange runs at once in one gateway process. A call past it waits in the queue (BRUTOR_AWS_STS_MAX_QUEUED). | a whole number, 1 or more | `32` |
| `BRUTOR_AWS_STS_MAX_QUEUED` | integer | `64` | both | Advanced. The most STS calls that wait, first come first served, for one of the BRUTOR_AWS_STS_MAX_IN_FLIGHT slots. A call that finds the queue full is refused with 503 token_service_unavailable. 0: no queue. | a whole number, 0 or more | `128` |
| `BRUTOR_AWS_STS_QUEUE_TIMEOUT_MS` | integer | `2000` | both | Advanced. How long, in milliseconds, an STS call waits in the queue for a slot before it is refused with 503 token_service_unavailable. | a whole number of milliseconds, 1 or more | `5000` |
| `BRUTOR_AZURE_AMBIENT_IDENTITY_TENANTS` | list | none | both | The tenants whose Azure models may sign in to Microsoft Entra ID as the gateway's own Azure identity (azure_auth_method managed_identity or workload_identity). An entry is a tenant id, for any identity of the gateway, or &lt;tenant id&gt;:&lt;client id&gt;, for that identity only. Unset: no tenant may; a model that tries is refused. A model's own application (client secret or certificate) needs no entry. | comma-separated tenant ids, each optionally :&lt;client id&gt; | `default` |
| `AZURE_FEDERATED_TOKEN_FILE` | path | none | both | The token Kubernetes projects into the gateway's pod for Microsoft Entra workload identity federation (set by the AKS workload identity webhook). It is read again at every sign-in. Unset: an Azure model with azure_auth_method workload_identity is refused. | a file path | `/var/run/secrets/azure/tokens/azure-identity-token` |
| `AZURE_CLIENT_ID` | string | none | both | The Entra application a workload-identity model signs in as when the model names none (set by the AKS workload identity webhook). | an application (client) id | `00000000-0000-0000-0000-000000000000` |
| `AZURE_TENANT_ID` | string | none | both | The Entra tenant of a workload-identity model that names none (set by the AKS workload identity webhook). | a tenant id or domain | `00000000-0000-0000-0000-000000000000` |
| `AZURE_AUTHORITY_HOST` | string | none | both | The Entra authority of a workload-identity model that names none (set by the AKS workload identity webhook). Only login.microsoftonline.com, login.microsoftonline.us and login.partner.microsoftonline.cn are used. | an Entra authority host or URL | `https://login.microsoftonline.com/` |
| `IDENTITY_ENDPOINT` | url | none | both | The managed identity endpoint of Azure App Service and Azure Container Apps (set by the platform). With IDENTITY_HEADER, a managed-identity model and the azure-key-vault keyring backend sign in there; without, at the instance metadata service. | an http:// or https:// URL | `http://localhost:42356/msi/token` |
| `IDENTITY_HEADER` (secret) | string | none | both | The value the managed identity endpoint of IDENTITY_ENDPOINT requires in X-IDENTITY-HEADER (set by the platform). | text | `<set by the platform>` |
| `JWT_EXPIRES_IN_SECS` | integer | `3600` | both | Lifetime, in seconds, of the tokens the gateway issues (MCP OAuth exchange; portal sessions in the Enterprise Edition). At most one day: the keyring keeps a retired key version verifying that long. Only the gateway reads it: the Control Plane's administrator sessions live a fixed eight hours. | a whole number of seconds, 1 to 86400 | `7200` |
| `BRUTOR_OAUTH_REFRESH_TOKEN_LIFETIME_SECS` | integer | `2592000` | both | Absolute lifetime, in seconds, of a grant of the OAuth facade (the MCP authorization server): its refresh tokens expire this long after the authorization code was redeemed, however often they are rotated, and the client then authorizes again. At most 90 days; 30 days by default. | a whole number of seconds, 1 to 7776000 | `1209600` |
| `BRUTOR_GATEWAY_DB_POOL_SIZE` | integer | `20` | both | Advanced. Most connections the gateway's PostgreSQL pool opens. The Control Plane reads the same variable to cap its bulk operations against the gateway. | a whole number, 1 or more | `50` |
| `BRUTOR_TOOL_PRICE_CEILING_USD` | integer | `100000` | both | The highest maximum price per call any tenant may set, in US dollars: a declared price (an MCP tool, resource or prompt, a skill, an agent task) above it is refused when it is called, whatever the tenant's own maximum (Settings, default 1000). Must be the Control Plane's value. | a whole number of US dollars, 1 to 1000000000 | `100000` |
| `BRUTOR_MCP_TIMEOUT_SECS` | integer | `30` | both | Seconds the gateway waits for an MCP server that has no timeout of its own configured. | a whole number of seconds, 1 or more | `60` |
| `BRUTOR_A2A_DELEGATION_MAX_AGE_SECS` | integer | `600` | both | Advanced. How long, in seconds, a signed delegation chain is trusted after it is issued (plus 60 s for clock skew), on every route, and the oldest parent step an agent-to-agent delegation may name: an older chain is treated as a replay. An agent that works longer than this on a delegated task before it calls the gateway or delegates further is refused too, so raise it above the longest such task; raising it widens the replay window by as much. At most one day: a retired key version must never sign a header that is still accepted. | a whole number of seconds, 1 to 86400 | `900` |
| `BRUTOR_EMBEDDING_MODEL` | string | none | both | Name of the embedding model of a tenant that has not chosen one. An agent needs no grant of its own for the tenant's embedding model. In the Enterprise Edition it is also what the knowledge base and the response cache embed with, and must equal the KB Uploader's and the Control Plane's BRUTOR_EMBEDDING_MODEL. No default. | a model name in the tenants' catalogs | `text-embedding-3-small` |
| `BRUTOR_JUDGE_MODEL` | string | none | both | Name of the model that judges semantic policies for a tenant that has not chosen one. Without either, a semantic policy has no judge and says so. | a model name in the tenants' catalogs | `gpt-4o-mini` |
| `BRUTOR_MEDIA_STORAGE_BACKEND` | string | none | both | Where uploaded and generated files are kept. filesystem: files under BRUTOR_MEDIA_FILESYSTEM_DIR, for ONE gateway instance; the gateway serves their signed download links itself at /v1/media/. s3: the bucket named by BRUTOR_MEDIA_BUCKET, for any number of instances (several instances are an Enterprise Edition deployment). memory: in the gateway's process, lost at restart (development and tests). Unset: filesystem when BRUTOR_MEDIA_FILESYSTEM_DIR is set, memory otherwise. | filesystem, s3 or memory | `s3` |
| `BRUTOR_MEDIA_BUCKET` | string | none | both | Bucket of the media store. Required when BRUTOR_MEDIA_STORAGE_BACKEND is s3: the gateway refuses to start without it. | a bucket name | `brutor-media` |
| `BRUTOR_MEDIA_S3_REGION` | string | none | both | Region of the media bucket. Unset: AWS_REGION, and us-east-1 when that is unset too. | a region name | `eu-north-1` |
| `AWS_REGION` | string | none | both | The AWS SDK's region. The gateway itself reads it only as the region of the media bucket when BRUTOR_MEDIA_S3_REGION is unset. | a region name | `eu-north-1` |
| `BRUTOR_MEDIA_S3_ENDPOINT` | url | none | both | Endpoint of an S3-compatible store (MinIO, R2) as the gateway reaches it. Unset: AWS S3 in the region. | an http:// or https:// URL | `http://minio:9000` |
| `BRUTOR_MEDIA_S3_PUBLIC_ENDPOINT` | url | none | both | Endpoint of the same store as a browser reaches it, used only in the signed download URLs the gateway hands out. Set it when that differs from BRUTOR_MEDIA_S3_ENDPOINT (a store on a container network). Unset: the endpoint the gateway uses. | an http:// or https:// URL | `http://localhost:9000` |
| `BRUTOR_MEDIA_S3_FORCE_PATH_STYLE_ENABLED` | boolean | `true` | both | Addresses the bucket as a path (endpoint/bucket), which MinIO and most S3-compatible stores need. Set false for AWS S3. | true, false, 1, 0, yes, no, on, off | `false` |
| `BRUTOR_MEDIA_S3_ACCESS_KEY_ID` | string | none | both | Access key of the media store. Set it together with BRUTOR_MEDIA_S3_SECRET_ACCESS_KEY, or set neither and the AWS SDK's own credential chain is used (an instance or task role). | an access key id | `brutor-media` |
| `BRUTOR_MEDIA_S3_SECRET_ACCESS_KEY` (secret) | string | none | both | Secret key of the media store. See BRUTOR_MEDIA_S3_ACCESS_KEY_ID. | a secret access key | `<the secret key of the media store>` |
| `BRUTOR_MEDIA_SIGNED_URL_TTL_SECS` | integer | `900` | both | Lifetime, in seconds, of a signed download URL. Never less than 60, at most one day (the keyring keeps a retired key version verifying that long). | a whole number of seconds, 1 to 86400; below 60 is 60 | `300` |
| `BRUTOR_MEDIA_FILESYSTEM_DIR` | path | none | both | Directory of the filesystem media store: a volume of its own, mounted into the gateway and backed up with the database. Setting it selects the filesystem store unless BRUTOR_MEDIA_STORAGE_BACKEND says otherwise. Each tenant's files are under a directory of their own; names are ids the gateway mints. The gateway creates the directory and refuses to start when it cannot write there. One gateway instance only: several instances (an Enterprise Edition deployment) need s3. | an absolute or relative directory path | `/var/lib/brutor/media` |
| `BRUTOR_MEDIA_FILESYSTEM_MAX_BYTES` | integer | `10737418240` | both | Size limit of the filesystem media store, in bytes: the total of the stored files. A write that would pass it is refused (HTTP 507, naming this variable); the media GC's deletes make room again. Each tenant's own media quota still applies within it. Default 10 GiB. | a whole number of bytes, 1 or more | `53687091200` |
| `BRUTOR_SKILL_RUNNER_URL` | url | `http://skill-runner:8210` | both | Base URL of the Skill Runner, which runs skill scripts for the gateway. It must point at the runner's BRUTOR_SKILL_RUNNER_LISTEN_ADDR. | an http:// or https:// URL | `http://localhost:8210` |
| `BRUTOR_SKILL_RUNNER_JWT_SECRET` (secret) | string | none | both | Secret the gateway signs each execution token for the Skill Runner with. Must equal the runner's BRUTOR_SKILL_RUNNER_JWT_SECRET. Unset: the gateway starts, and every skill execution fails with a message that names this variable. | at least 32 characters (the runner refuses a shorter one) | `<output of: openssl rand -hex 32>` |
| `BRUTOR_SKILL_RUNNER_SANDBOX_TIMEOUT_SECS` | integer | `30` | both | Advanced. Wall-clock limit, in seconds, of a skill script in SANDBOX mode. The Skill Runner enforces it; the gateway reads the same variable to wait for a run that long plus a margin. Set the same value on both. | a whole number of seconds, 1 or more | `60` |
| `BRUTOR_SKILL_RUNNER_TRUSTED_TIMEOUT_SECS` | integer | `120` | both | Advanced. Wall-clock limit, in seconds, of a skill script in TRUSTED mode. The Skill Runner enforces it; the gateway reads the same variable to wait for a run that long plus a margin. Set the same value on both. | a whole number of seconds, 1 or more | `300` |
| `BRUTOR_OUTBOUND_ALLOW_HOSTS` | list | none | both | Outbound policy. Destinations of MCP servers, model endpoints, agents, IdPs, webhooks and witnesses at a private address (loopback, RFC 1918, carrier-grade NAT, IPv6 unique-local, and a name that resolves to one) are refused unless listed here; link-local and cloud metadata addresses are refused whatever this says. A host name allows every address it resolves to, *.domain the domain and its subdomains, an address or CIDR range those addresses. The Control Plane and KB Connector Sync read the same variable. | comma-separated host names, *.domain, IP addresses and CIDR ranges (no port, scheme or path) | `mcp.internal,*.corp.example,10.20.0.0/16,ollama` |
| `BRUTOR_OUTBOUND_LIST_LIMITS` | list | none | both | Outbound policy. The outer limits of Allowed addresses in the Admin Console: an entry there holds only inside one of these. An address or network inside a network named here, a host name or *.domain inside a name named here. Unset: no outer limit. It does not limit BRUTOR_OUTBOUND_ALLOW_HOSTS. Set the same value on the Control Plane, the Core Gateway, KB Connector Sync and the MCP Registry: each applies it itself. | comma-separated host names, *.domain, IP addresses and CIDR ranges (no port, scheme or path) | `10.20.0.0/16,*.corp.example` |
| `BRUTOR_OUTBOUND_OWN_SERVICES` | list | none | both | Outbound policy. The installation's own services (database, Redis, object store, Qdrant, internal services) and networks, which no entry of Allowed addresses in the Admin Console ever opens. Each service knows the ones its own settings name; list here the others: those that only another service connects to, replicas, and the node and pod networks of a cluster. The download packages and the chart fill it in. Set the same value on the Control Plane, the Core Gateway, KB Connector Sync and the MCP Registry. | comma-separated host names, *.domain, IP addresses and CIDR ranges (no port, scheme or path) | `postgres,redis,minio,10.244.0.0/16` |
| `BRUTOR_OUTBOUND_PROXY` | string | none | both | Egress proxy for administrator destinations (MCP servers, model providers, agents, IdPs, webhooks, witnesses, fetched URLs). An https destination goes through it with CONNECT; TLS runs end to end to the destination and is verified against the system's roots and BRUTOR_EXTRA_CA_FILE's; the outbound policy judges the destination (every address its name resolves to) before the egress proxy is asked for it, and every redirect hop again. An http destination and a host BRUTOR_OUTBOUND_NO_PROXY lists are connected directly, under the policy. An https:// proxy is reached over TLS, verified the same way. The installation's own services never go through it. Unset: every destination is connected directly. The Control Plane, KB Connector Sync and MCP Registry read the same variable. | an http:// or https:// URL with a host and optional port; no credentials, path or query | `http://proxy.corp.example:3128` |
| `BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE` | path | none | both | File whose first line is the egress proxy's username:password, sent as Basic Proxy-Authorization on each CONNECT; never logged. Set only with BRUTOR_OUTBOUND_PROXY. Unset: the egress proxy is asked without credentials. The start is refused when the file cannot be read or is not of that form. | a path to a readable file whose first line is username:password | `/run/secrets/brutor-proxy-credentials` |
| `BRUTOR_OUTBOUND_NO_PROXY` | list | none | both | Administrator destinations connected directly although BRUTOR_OUTBOUND_PROXY is set (a model server on the private network, a cloud provider's private endpoint), still under the outbound policy. Matched against the URL's host as written: a host name exactly, *.domain the domain and its subdomains, an IP address or CIDR range an address literal. Set only with BRUTOR_OUTBOUND_PROXY. | comma-separated host names, *.domain, IP addresses and CIDR ranges (no port, scheme or path) | `models.corp.example,*.svc.cluster.local,10.20.0.0/16` |
| `HTTP_PROXY` (secret) | string | none | both | Not used: the gateway routes nothing through the environment's proxy variables. Administrator destinations go through BRUTOR_OUTBOUND_PROXY alone. The start is refused when this is set and does not name the same proxy (scheme, host and port) as BRUTOR_OUTBOUND_PROXY. | unset, or the egress proxy BRUTOR_OUTBOUND_PROXY names | `<http://proxy.corp.example:3128>` |
| `HTTPS_PROXY` (secret) | string | none | both | Not used: the gateway routes nothing through the environment's proxy variables. Administrator destinations go through BRUTOR_OUTBOUND_PROXY alone. The start is refused when this is set and does not name the same proxy (scheme, host and port) as BRUTOR_OUTBOUND_PROXY. | unset, or the egress proxy BRUTOR_OUTBOUND_PROXY names | `<http://proxy.corp.example:3128>` |
| `ALL_PROXY` (secret) | string | none | both | Not used: the gateway routes nothing through the environment's proxy variables. Administrator destinations go through BRUTOR_OUTBOUND_PROXY alone. The start is refused when this is set and does not name the same proxy (scheme, host and port) as BRUTOR_OUTBOUND_PROXY. | unset, or the egress proxy BRUTOR_OUTBOUND_PROXY names | `<http://proxy.corp.example:3128>` |
| `NO_PROXY` (secret) | string | none | both | Not used: the gateway reads BRUTOR_OUTBOUND_NO_PROXY instead. The start is refused when this is set and does not list the same entries as BRUTOR_OUTBOUND_NO_PROXY (a leading dot read as *.). | unset, or the entries of BRUTOR_OUTBOUND_NO_PROXY | `<*.corp.example,10.0.0.0/8>` |
| `http_proxy` (secret) | string | none | both | Not used: the gateway routes nothing through the environment's proxy variables. Administrator destinations go through BRUTOR_OUTBOUND_PROXY alone. The start is refused when this is set and does not name the same proxy (scheme, host and port) as BRUTOR_OUTBOUND_PROXY. | unset, or the egress proxy BRUTOR_OUTBOUND_PROXY names | `<http://proxy.corp.example:3128>` |
| `https_proxy` (secret) | string | none | both | Not used: the gateway routes nothing through the environment's proxy variables. Administrator destinations go through BRUTOR_OUTBOUND_PROXY alone. The start is refused when this is set and does not name the same proxy (scheme, host and port) as BRUTOR_OUTBOUND_PROXY. | unset, or the egress proxy BRUTOR_OUTBOUND_PROXY names | `<http://proxy.corp.example:3128>` |
| `all_proxy` (secret) | string | none | both | Not used: the gateway routes nothing through the environment's proxy variables. Administrator destinations go through BRUTOR_OUTBOUND_PROXY alone. The start is refused when this is set and does not name the same proxy (scheme, host and port) as BRUTOR_OUTBOUND_PROXY. | unset, or the egress proxy BRUTOR_OUTBOUND_PROXY names | `<http://proxy.corp.example:3128>` |
| `no_proxy` (secret) | string | none | both | Not used: the gateway reads BRUTOR_OUTBOUND_NO_PROXY instead. The start is refused when this is set and does not list the same entries as BRUTOR_OUTBOUND_NO_PROXY (a leading dot read as *.). | unset, or the entries of BRUTOR_OUTBOUND_NO_PROXY | `<*.corp.example,10.0.0.0/8>` |
| `BRUTOR_A2A_DEMO_HANDLERS_ENABLED` | boolean | `false` | both | Runs the built-in demonstration handlers of inbound A2A agents (the sample agent card's multi-turn dialog, handler type multi_turn_demo). Off: a message to a capability bound to one is refused with UnsupportedOperationError, like any capability no handler runs. For a trial or demonstration installation only, never for production traffic. | true, false, 1, 0, yes, no, on, off | `true` |
| `BRUTOR_AUTONOMY_FALLBACK_FLOOR` | string | `restricted` | both | Autonomy level an agent runs at while the governance database cannot be read and the gateway has no recent level for it. restricted keeps reads and chat serving and holds everything that changes the world; suspended stops the agent. | autonomous, approval_required, restricted or suspended | `suspended` |
| `BRUTOR_AUDIT_SIGNING_KEY` (secret) | string | none | both | Ed25519 seed the gateway signs audit-chain checkpoints, manifests and prune records with. The packages generate it at first start. Unset, and BRUTOR_AUDIT_SIGNING_KEY_REF unset: the rows are still hash-chained, nothing is signed, and /health reports the chain as unsigned (critical). | exactly 64 hexadecimal characters (32 bytes) | `<output of: openssl rand -hex 32>` |
| `BRUTOR_AUDIT_SIGNING_KEY_REF` | string | none | both | A signing key held by the keyring's key backend (BRUTOR_KEYRING_BACKEND), in the backend's spelling: an AWS KMS key ARN or id, a Cloud KMS key version, a Key Vault key URL, a Vault Transit key (&lt;mount&gt;/keys/&lt;name&gt;), a PKCS#11 URI. The audit chain is then signed inside the KMS or HSM (Ed25519, or ECDSA P-256 over SHA-256), and the private key never reaches the gateway. Checked at start: the gateway does not start when the key does not sign. Not together with BRUTOR_AUDIT_SIGNING_KEY. | a key reference of the active key backend | `arn:aws:kms:eu-west-1:111122223333:key/0b6a1f3e-1d2c-4e5f-8a9b-0c1d2e3f4a5b` |
| `BRUTOR_REQUIRE_SIGNED_EVIDENCE_ENABLED` | boolean | `false` | both | The gateway does not start unless the audit chain and the evidence are signed: BRUTOR_AUDIT_SIGNING_KEY or BRUTOR_AUDIT_SIGNING_KEY_REF, and BRUTOR_EVIDENCE_SIGNING_KEY or BRUTOR_EVIDENCE_SIGNING_KEY_REF. The packages (Docker Compose, Helm) set it. Off: a key that is missing leaves its records unsigned, and /health lists that as a critical. | true, false, 1, 0, yes, no, on, off | `true` |
| `BRUTOR_AUDIT_TRUSTED_KEYS` | list | none | both | Public keys, besides the gateway's own, whose audit-chain checkpoints verify: the keys of earlier instances and, in an Enterprise Edition deployment of several, of the other instances. | comma-separated public keys in hex: Ed25519 (64 characters, or its SubjectPublicKeyInfo) or the SubjectPublicKeyInfo of a P-256 key | `3f9a0c1e5b7d2f4a6c8e0b1d3f5a7c9e1b3d5f7a9c0e2b4d6f8a1c3e5b7d9f0a` |
| `BRUTOR_AUDIT_LOSS_POLICY` | string | `fail_closed` | both | What the gateway does when it cannot keep the audit record of a governed call. fail_closed: a call is admitted only when the audit writer has room for its record, and refused with 503 and Retry-After, before anything is sent upstream, when it has none or can persist nothing; no record is discarded. shed: calls are never refused for this; a record the writer cannot keep is discarded, counted (brutor_audit_rows_lost_total) and raised as a critical Inbox item. shed is logged at every start. | fail_closed or shed | `fail_closed` |
| `BRUTOR_AUDIT_WAL_DIR` | path | none | both | Directory of the audit spill: an append-only, checksummed file the audit writer appends to (and flushes to disk) when neither Postgres nor the Redis spool takes its records, replayed into Postgres once it does. A volume of its own that survives a restart. Each process writes a directory of its own, and adopts and replays one a process that stopped left behind; in an Enterprise Edition deployment of several instances they may share one volume. The volume must support advisory file locks. The gateway refuses to start when it cannot create and lock its directory there. Required under BRUTOR_AUDIT_LOSS_POLICY=fail_closed (the default): every admitted governed call's intent (who called, with what, on which route) is written here and flushed to disk, in group commits, before the call is sent, and a call whose intent cannot be written is refused; after a crash the next process records each call that was in flight as interrupted. Unset under shed: no intents and no spill. | an absolute or relative directory path | `/app/audit-wal` |
| `BRUTOR_AUDIT_WAL_MAX_BYTES` | integer | `1073741824` | both | Size limit of this instance's audit spill, in bytes. When a record would pass it, or the volume is out of space, the spill takes nothing more and BRUTOR_AUDIT_LOSS_POLICY decides: fail_closed refuses governed calls while no store takes records; shed discards and reports them. Default 1 GiB. | a whole number of bytes, 1 or more | `4294967296` |
| `BRUTOR_AUDIT_ADMISSION_WAIT_MS` | integer | `1000` | both | How long a governed call waits for room in the audit writer before it is refused with 503 and Retry-After (fail_closed only). The writer has room for as many records as are not yet persisted; this bounds the wait when it is full. | a whole number of milliseconds, 1 or more | `2000` |
| `BRUTOR_SPOOL_MAX_ITEMS` | integer | `1000000` | both | The most items each Redis spool list holds (usage rows waiting for the database, refused usage rows, audit rows and batches). A full list refuses more, and nothing is evicted: usage rows are then held and governed calls refused with 503 usage_unavailable; audit rows go to the local spill. | a whole number of items, 1 or more | `2000000` |
| `BRUTOR_USAGE_DEAD_LETTER_TTL_SECS` | integer | `86400` | both | How long a usage row the database refused is retried (with a growing interval) before it is recorded in usage_log_dead_letters and raised in the tenant's Inbox. | a whole number of seconds, 1 or more | `172800` |
| `BRUTOR_EVIDENCE_SIGNING_KEY` (secret) | string | none | both | Ed25519 seed of the deployment's evidence key: every governed decision is sealed as a signed statement with it. Unset, and BRUTOR_EVIDENCE_SIGNING_KEY_REF unset: no record is sealed, traffic is unaffected, and the console says so. When replacing it, add its public key and the instant it stopped signing to BRUTOR_EVIDENCE_RETIRED_KEYS. | exactly 64 hexadecimal characters (32 bytes) | `<output of: openssl rand -hex 32>` |
| `BRUTOR_EVIDENCE_SIGNING_KEY_REF` | string | none | both | The deployment's evidence key held by the keyring's key backend (BRUTOR_KEYRING_BACKEND), in the backend's spelling: an AWS KMS key ARN or id, a Cloud KMS key version, a Key Vault key URL, a Vault Transit key (&lt;mount&gt;/keys/&lt;name&gt;), a PKCS#11 URI. Action records and tree heads are then signed inside the KMS or HSM, as EdDSA (an Ed25519 key) or ES256 (a P-256 key), and the private key never reaches the gateway. Checked at start: the gateway does not start when the key does not sign. Not together with BRUTOR_EVIDENCE_SIGNING_KEY. When replacing it, add its public key and the instant it stopped signing to BRUTOR_EVIDENCE_RETIRED_KEYS. | a key reference of the active key backend | `arn:aws:kms:eu-west-1:111122223333:key/7c2e9a14-3b5d-4f60-9e8a-1d2c3b4a5f60` |
| `BRUTOR_EVIDENCE_TENANT_KEY_CUSTODY` | string | `sealed` | both | Where a tenant's own evidence key is made when a rotation names no key. sealed: an Ed25519 (or P-256) seed sealed with the installation keyring. backend: a key the gateway creates for the tenant on the keyring's key backend (BRUTOR_KEYRING_BACKEND: AWS KMS, Cloud KMS, Key Vault, Vault Transit, PKCS#11), ES256 unless the rotation asks for EdDSA; its private half never reaches the gateway, and a retired one is disabled on the backend. Checked at start: backend needs a key backend that creates signing keys. A rotation may name an existing backend key instead, whatever this says. | sealed, backend | `backend` |
| `BRUTOR_EVIDENCE_RETIRED_KEYS` | list | none | both | Earlier deployment evidence keys, each with the instant it stopped signing. Still published (with that instant as valid_until) and trusted for what they signed before it; a signature dated at or after it is refused, and nothing is signed with them. | comma-separated KEY@RETIRED_AT: the public key in hex, Ed25519 (64 characters) or the DER SubjectPublicKeyInfo of a P-256 key (182 characters), and the RFC 3339 instant it stopped signing | `3f9a0c1e5b7d2f4a6c8e0b1d3f5a7c9e1b3d5f7a9c0e2b4d6f8a1c3e5b7d9f0a@2026-11-20T09:00:00Z` |
| `BRUTOR_DEPLOYMENT_ID` | string | `default` | both | Stable identity of this deployment. It is hashed into the identifier of every tenant's evidence log: set it once and never change it, a new value starts new logs. | any text | `acme-prod` |
| `BRUTOR_EVIDENCE_ISSUER` | string | none | both | Issuer written into every signed statement. Unset: urn:brutor:deployment:&lt;BRUTOR_DEPLOYMENT_ID&gt;. A deployment that publishes a did:web sets it here. | a URI | `did:web:gateway.example.com` |
| `BRUTOR_EVIDENCE_HEAD_CADENCE_ENTRIES` | integer | `100` | both | A signed tree head is issued for a tenant's evidence log once this many entries are not yet covered by one. | a whole number, 1 or more | `500` |
| `BRUTOR_EVIDENCE_HEAD_CADENCE_SECS` | integer | `900` | both | A signed tree head is issued once the oldest entry not yet covered by one is this many seconds old. Checked when an entry is appended: an idle log issues none. | a whole number of seconds, 1 or more | `300` |
| `BRUTOR_EVIDENCE_WITNESS_ENABLED` | boolean | `true` | both | Registers signed tree heads with the tenants' witnesses. An incident kill switch: false stops every call to a witness and traffic is unaffected; each head issued meanwhile is recorded as unwitnessed (a receipt row with verdict skipped per witness, naming this variable, and a warning in the log), so a verifier sees standalone heads for that period. Back to true, the retry loop submits those heads (up to 30 days old). | true, false, 1, 0, yes, no, on, off | `false` |
| `BRUTOR_EVIDENCE_PROFILE_AAC_ENABLED` | boolean | `false` | both | Experimental. Serves the Agent Action Capsule export of evidence records, which follows an individual Internet-Draft: its format, its route and this setting may change or be removed in any release, and a capsule is not covered by the evidence compatibility promise (records and bundles are). Off: that route answers 404. | true, false, 1, 0, yes, no, on, off | `true` |
| `BRUTOR_METRICS_ENABLED` | boolean | `false` | both | Records Prometheus metrics and serves them at /metrics on BRUTOR_METRICS_LISTEN_ADDR. Off: nothing is recorded and that listener is not opened. | true, false, 1, 0, yes, no, on, off | `true` |
| `BRUTOR_METRICS_LISTEN_ADDR` | socket_addr | `127.0.0.1:9464` | both | Address of the /metrics listener, apart from the public one. Bound only when BRUTOR_METRICS_ENABLED is true. It has no authentication: the default is loopback only. To let a Prometheus on another host (or another container) scrape it, set 0.0.0.0:9464 and keep the port on a private network; never publish it. | host:port | `0.0.0.0:9464` |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | string | none | both | OTLP endpoint (gRPC) traces are exported to. Unset: no trace is exported. An https endpoint is exported to over TLS, its certificate verified against the system's roots and BRUTOR_EXTRA_CA_FILE's; an http endpoint is plain gRPC. The OpenTelemetry SDK reads its other OTEL_* variables itself. | an OTLP endpoint URL (https for TLS, http for plain gRPC) | `https://otel-collector:4317` |
| `OTEL_SERVICE_NAME` | string | `brutor-gateway-core` | both | service.name of the exported traces. | a service name | `brutor-gateway-core-eu` |
| `BRUTOR_CLOUD_IP_RANGES_DIR` | path | none | both | Directory of the cloud providers' published IP range files and their PROVENANCE.json, as the gateway's --fetch-cloud-ip-ranges writes them: labels client addresses inside them as cloud (aws:&lt;region&gt;, gcp:&lt;scope&gt;, azure:&lt;region&gt;) for the network findings, reloaded within ten minutes of a change; a platform alert is raised when a file is older than 30 days. Never used for enforcement. Unset: no address is classed cloud. | a directory path | `/etc/brutor/cloud-ip-ranges` |
| `BRUTOR_IP_INTEL_MMDB_PATH` | list | none | both | Up to two IP intelligence databases in the MaxMind DB format (MaxMind GeoLite2 or GeoIP2 ASN and Country, or one IPinfo file), obtained by the operator under the provider's licence; Brutor ships none. Labels addresses of class other with their ASN and country (as&lt;asn&gt;:&lt;CC&gt;) for the network findings, reloaded within ten minutes of a change. Never used for enforcement. Unset: no ASN or country labels. | one or two file paths, comma-separated | `/etc/brutor/GeoLite2-ASN.mmdb,/etc/brutor/GeoLite2-Country.mmdb` |
| `BRUTOR_CONTROL_PLANE_INTERNAL_URL` | url | none | both | The Control Plane's internal base URL, to which the mTLS listener forwards the findings of partners authenticated by their client certificate (POST /v1/integrations/findings on BRUTOR_GATEWAY_MTLS_LISTEN_ADDR), with BRUTOR_GATEWAY_SERVICE_API_KEY. Unset: those findings are answered 503 integration_mtls_unavailable; partners that post to the Control Plane with a workload-identity token or a shared secret are not affected. | an http:// or https:// URL with a host and no user, query or fragment | `http://control-plane:5050` |
| `BRUTOR_GATEWAY_SERVICE_API_KEY` (secret) | string | none | both | The platform service key: the value the Control Plane holds under the same name and registers at a start. The gateway presents it to the Control Plane when it forwards a partner's finding from the mTLS listener. Required when BRUTOR_CONTROL_PLANE_INTERNAL_URL is set; never logged. | at least 32 characters, not a placeholder from an example file | `<the service API key of the installation>` |
| `BRUTOR_LOG_JSON_ENABLED` | boolean | `false` | both | Writes the log as JSON lines, one object per event, for a log collector. Off: human-readable lines. RUST_LOG still chooses what is logged. | true, false, 1, 0, yes, no, on, off | `true` |
| `RUST_LOG` | string | `brutor_gateway_core=info,tower_http=info` | both | Log filter. The gateway does not start with a filter that does not parse. | tracing filter directives (target=level, comma-separated) | `brutor_gateway_core=debug,tower_http=info` |

<!-- env-registry:end -->

## Development

Tests need a throwaway PostgreSQL and Redis, never a database that holds data (the test
harness creates and drops databases on the server it is given):
[`tests/integration/README.md`](tests/integration/README.md).

```bash
cargo nextest run --locked --workspace --lib --tests --features db-tests
```

Gates, run in this workspace (CI workflow `.github/workflows/core-gateway.yml`: jobs `test`,
`clippy`, `fmt`, `deny`, `benches`, `test-schema-superset`, `community-alone`,
`community-image`):

```bash
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo deny --locked check
cargo bench --no-run --locked --profile bench-compile
cargo nextest run --locked --workspace --lib --tests --features db-tests
```

Also from the root: `scripts/lint-ratchet.sh` (the count of lint suppressions only goes down;
CI job `clippy`), `./tests/schema/gen-test-superset.py --check` and
`scripts/third-party-licenses.sh --check` (see [License](#license)). The pre-commit hooks
(`.pre-commit-config.yaml` at the repository root) run `cargo fmt` and `cargo clippy` on this
workspace and insert the licence header into new `.rs` files.

**The Community workspace stands alone.** `scripts/ci-community-alone.sh` runs all of the
above in a tree that has no `enterprise/` (the CI job `community-alone` removes it first), with
no private dependency and no sibling repository. A test that reads another tree asks
`tests/support/roots.rs` where it is (`BRUTOR_ENTERPRISE_ROOT`, `BRUTOR_CONTROL_REPO`,
`BRUTOR_SKILL_RUNNER_REPO`, `BRUTOR_EDITION_RECORDS_DIR`); a test that needs a sibling that is
absent is skipped there, and the script's summary lists it. `BRUTOR_TEST_SIBLINGS=required`
turns every such skip into a failure.

What the images are called and say about themselves is one list, `scripts/image-names.txt`
(`tests/image_names_guard.rs`; `scripts/image-check.sh <edition> <image>` for a built image).

### Engineering rules

A bug here is usually a governance bug: a control that silently does not apply. Before changing
anything on an enforcement path:

1. **Fail closed.** A control that cannot decide refuses. An error is never turned into `None`,
   `0`, an empty list or `Default` on an enforcement path, and a result produced by an error is
   never cached. The rule and every control's outage behaviour:
   [`src/services/failure-semantics.md`](src/services/failure-semantics.md);
   `tests/fail_closed_guard.rs` pins it.
2. **Never weaken a gate to get green.** No deleted or loosened test, assertion, lint,
   `deny.toml` rule or timeout. If a gate is wrong, the change says so, with the reason.
3. **A defect gets a failing test first,** then the fix, then a guard for the class when the
   bug is a pattern (`tests/*_guard.rs`; each is proven against the shape it forbids).
4. **Builds are locked.** `Cargo.lock` is committed, CI and the image build with `--locked`,
   the toolchain is pinned in `rust-toolchain.toml` and the Dockerfile's `rust:` tag matches it.
5. **Dependencies are reviewed.** `cargo deny --locked check` passes and every `deny.toml`
   exception carries its reason.
6. **No new lint suppression** without a stated reason and the narrowest scope
   (`scripts/lint-ratchet.sh`).
7. **Safe Rust.** No `unsafe` in production code.
8. **Limits are admitted, never read-then-decided.** A usage limit is a dimension of the
   request's one atomic admission (`src/services/limits.rs`, `usage_state::admission`),
   reserved against the worst case and settled to the actual. A limit that holds across
   instances (the Enterprise Edition's clustering) and concurrent requests is proven against a real Redis, not the in-memory twin
   (`tests/integration/admission_redis.rs`, `quota_counter_redis.rs`).

## Project layout

| Path | What |
|---|---|
| `src/main.rs`, `src/builder.rs`, `src/app.rs` | The binary, the builder (pools, state, tasks, the extension interface) and the router |
| `src/routes/` | HTTP handlers, one module per surface |
| `src/services/` | Authentication, limits and admission, guardrails, routing, provider adapters, caches, evidence. [`failure-semantics.md`](src/services/failure-semantics.md): what each control does when it cannot decide |
| `src/middleware/tenant.rs` | Tenant resolution and isolation |
| `src/config/mod.rs` | Configuration from the environment |
| `crates/` | The evidence crates (`brutor-evidence`, `brutor-cose`, `brutor-ctlog`, `brutor-tsp`, `brutor-aac`, `brutor-verify`) |
| `enterprise/` | The Enterprise workspace |
| `tests/` | Source-scan guards (`*_guard.rs`), conformance and route tests; `tests/integration/` needs a database |
| `benches/` | Criterion benchmarks: [`benches/README.md`](benches/README.md) |
| `docs/getting-started-guide.md` | From a checkout to a running gateway and a first call. The only file under `docs/`; user documentation is on docs.brutor.ai |
| `deploy/`, `docker-compose.yml` | A development observability stack (OpenTelemetry collector, Prometheus, Loki, Grafana) |
| `vectors/` | Test vectors for the evidence formats |

Developer notes beside the code: [`src/services/cache/README.md`](src/services/cache/README.md)
(configuration caches and invalidation),
[`src/services/llm_adapter/README.md`](src/services/llm_adapter/README.md) (provider adapters).
The A2A types follow the A2A v1.0.0 release:
[specification](https://github.com/a2aproject/A2A/blob/v1.0.0/docs/specification.md),
[proto](https://github.com/a2aproject/A2A/blob/v1.0.0/specification/a2a.proto).


## What the gateway serves

| Prefix | What |
|---|---|
| `/v1/proxy/llm` | OpenAI-compatible LLM API: chat completions, responses, completions, embeddings, model listing; images, speech, transcription and video under the same prefix |
| `/v1/messages` | Anthropic Messages API, native (and `/v1/messages/count_tokens`) |
| `/v1beta/models/{model}:…` | Gemini API, native |
| `/v1/proxy/mcp/{server_id}`, `/v1/proxy/vmcp/{virtual_server_id}` | MCP servers and virtual MCP servers |
| `/a2a/{tenant_id}/{card_name}`, `/v1/proxy/a2a`, `/.well-known/agent-card/…` | A2A v1.0: tasks, messages, push notification configs, agent cards |
| `/v1/proxy/skills` | Agent skills: catalog, execution |
| `/v1/proxy/files` | Files used by the media routes |
| `/v1/media` | Signed download links of the filesystem media store (the link is the credential) |
| `/v1/proxy/oauth` | OAuth proxy in front of MCP servers' identity providers |
| `/v1/approvals` | Held tool calls: an agent polls `/v1/approvals/{id}/poll` |
| `/v1/runs`, `/v1/audit`, `/v1/evidence`, `/.well-known/brutor-evidence-keys.json` | Runs, audit chain verification, sealed action records and the public evidence keys |
| `/v1/ingest/otel` | OpenTelemetry GenAI trace ingest (reported evidence) |
| `/v1/assurance`, `/v1/internal/approvals` | Called by the Control Plane with the platform service key |
| `/health`, `/healthz`, `/ready`, `/v1/auth/info` | Liveness (the status), readiness and the edition, no credential. Nothing that fingerprints the build: the detail of `/health` answers the platform service key or a system administrator, `/v1/version` (version, runtime, edition, features) any valid credential |
| `/docs` | Swagger UI over the gateway's OpenAPI document (`openapi/proxy-openapi.json`). The document does not describe every route: `tests/fixtures/openapi_coverage/community.txt` says, route by route, which it does (and `enterprise/tests/fixtures/openapi_coverage/enterprise.txt` for the Enterprise gateway) |

Every other route needs a credential (an API key, prefix `sk_brutor_api_`, as
`Authorization: Bearer` or `X-API-Key`; an administrator's token; an agent's workload token) and
a tenant (`X-Tenant-ID`, or the key's own). `tests/integration/credential_surface_matrix.rs`
records what every route answers to every kind of credential.

## Where media files are kept

Uploaded and generated files (`/v1/proxy/files`, images, speech, video) go to one of three
stores, chosen by `BRUTOR_MEDIA_STORAGE_BACKEND`; unset, the filesystem store when
`BRUTOR_MEDIA_FILESYSTEM_DIR` is set and the in-memory one otherwise:

- **filesystem**: files under `BRUTOR_MEDIA_FILESYSTEM_DIR` (in the packages, a named volume
  mounted into the gateway), at most `BRUTOR_MEDIA_FILESYSTEM_MAX_BYTES` bytes in total
  (default 10 GiB). Each tenant's files are under a directory of their own
  (`<tenant>/<kind>/<yyyy>/<mm>/<file_id>.<ext>`, with the Content-Type in a `.meta` file
  beside each); names are ids the gateway mints, never a caller's. A write is atomic (a
  temporary file under `.tmp/`, renamed into place) and one that would pass the limit is
  refused with HTTP 507 naming the setting; the media GC's deletes make room again, and the
  tenants' own media quotas apply within the limit. The gateway serves the signed download
  links itself, at `<BRUTOR_GATEWAY_PUBLIC_URL>/v1/media/<key>?expires=…&signature=…`: the
  signature is HMAC-SHA256 over the tenant, the key and the expiry, with a key the keyring
  derives for media links (`ENCRYPTION_KEY`); a link lives `BRUTOR_MEDIA_SIGNED_URL_TTL_SECS`, and an unknown, expired or
  altered link answers 404. **One gateway instance only**: several instances are an Enterprise
  Edition deployment and need s3 (an Enterprise gateway that runs as several instances with
  this store logs a warning at start, and an error when a second instance uses it). Back the
  directory up with the database.
- **s3**: a bucket (`BRUTOR_MEDIA_BUCKET`, AWS S3 or an S3-compatible store such as MinIO),
  for any number of instances (several are an Enterprise Edition deployment); the links are
  the store's presigned URLs.
- **memory**: in the gateway's process, lost at a restart (development and tests).

## Logs

Human-readable lines by default; `BRUTOR_LOG_JSON_ENABLED=true` writes one JSON object per
line, for a log collector. `RUST_LOG` chooses what is logged.

## One instance

A Community gateway runs as one instance per Redis and database. At start it takes a lease in
Redis (`brutor:instance:core`, 15 seconds, renewed every 5). A second instance waits up to 20
seconds for the lease and then refuses to start, naming the Enterprise Edition; a graceful stop
releases the lease, so a restart does not wait. Running several instances is the Enterprise
Edition's clustering extension.


## Editions

| | Community | Enterprise |
|---|---|---|
| Where | repository root: `src/`, `crates/*` | `enterprise/`: its own workspace, `Cargo.lock` and `deny.toml` |
| Crate and binary | `brutor-gateway-core` | `brutor-gateway-enterprise` (depends on `..` and on a private licence library) |
| Image | `Dockerfile` → `ghcr.io/brutor-ai/brutor-agent-control-core-gateway` | `enterprise/Dockerfile` → `ghcr.io/brutor-ai/brutor-agent-control-enterprise-core-gateway` |
| Licence key | none | `BRUTOR_LICENSE_KEY`, checked before anything is connected |
| Instances | one (see "One instance") | several, with the clustering extension |

The Enterprise gateway is the Community gateway plus nine extensions: the licence gate, batch
jobs, the User Portal API (`/v1/portal/*`), the prompt cache, the response cache, the Knowledge
Base, system administrators, clustering and the runtime-hooks Decision API. They register
through the extension interface, `GatewayBuilder` / `Extension` in `src/builder.rs`. A Community
gateway serves no `/v1/portal/*` route and answers a system administrator's token as an unknown
credential. The Enterprise workspace has its own README; it is not part of the Community tree.

The boundary between the editions is one file, `editions.yaml`, at the root of the repository,
checked against the code by `check_editions.py` beside it.

## Documentation

Install and first steps: <https://docs.brutor.ai/installation/quickstart/>; configuration: <https://docs.brutor.ai/installation/configuration/>; LLM API: <https://docs.brutor.ai/reference/llm-proxy-api/>; MCP and A2A: <https://docs.brutor.ai/reference/mcp-a2a-api/>; LLM routing: <https://docs.brutor.ai/governance/llm-routing/>; metrics and slow-request triage: <https://docs.brutor.ai/observability/metrics/>, <https://docs.brutor.ai/observability/slow-request-triage/>.

## Security

See SECURITY.md at the repository root.

## License

Apache License, Version 2.0 (see LICENSE at the repository root). Source files carry the
Apache-2.0 header; the extensions under `enterprise/` are proprietary.

**Third-party licences.** [`THIRD_PARTY_LICENSES`](THIRD_PARTY_LICENSES) lists every crate the
binary is built from (from `Cargo.lock`: version, SPDX licence) and the full licence texts,
with the Swagger UI the binary embeds; the Enterprise workspace has its own,
`enterprise/THIRD_PARTY_LICENSES`. Both are written by `scripts/third-party-licenses.sh`
(cargo-about 0.9.3, `cargo install --locked --features cli cargo-about@0.9.3`; configuration
`about.toml`, which accepts exactly `deny.toml`'s licences, and `about.hbs`); `--check` fails
when a file is not current, and CI and the image build run it. Each image carries the file at
`/usr/share/licenses/brutor/THIRD_PARTY_LICENSES` and `/app/THIRD_PARTY_LICENSES` (label
`ai.brutor.third-party-licenses`). `tests/third_party_licenses_guard.rs` holds the pieces together.
