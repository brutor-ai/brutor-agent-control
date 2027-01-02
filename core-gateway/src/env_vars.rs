// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The Core Gateway's environment variables: every one the Community gateway
//! reads, defined once. `.env.example`, the configuration table in
//! `README.md` and `--print-env` are generated from [`REGISTRY`];
//! `config::AppConfig` and the services read through it. Adding a variable
//! here without a reader, or reading the environment anywhere else, fails
//! `tests/env_registry.rs`.
//!
//! A variable only the Enterprise Edition reads is not here: it is defined
//! and read in the Enterprise workspace, in the module of the extension that
//! reads it, and joins the registry of that distribution through
//! `Extension::env_vars` ([`assemble`], which the builder calls on the
//! extensions it was composed with).

use std::str::FromStr;
use std::sync::{Arc, PoisonError, RwLock};

use crate::env_registry::{Edition, Env, EnvError, EnvVar, Kind, Problem, Registry};

// ── listening ──────────────────────────────────────────────────────────────

pub static BRUTOR_GATEWAY_LISTEN_ADDR: EnvVar = EnvVar {
    name: "BRUTOR_GATEWAY_LISTEN_ADDR",
    kind: Kind::SocketAddr,
    default: Some("0.0.0.0:8100"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Address the gateway's HTTP server binds: every /v1 route. The Control Plane \
                  and the workers reach the gateway at this address.",
    example: "127.0.0.1:8100",
    accepted: "host:port",
};

pub static BRUTOR_GATEWAY_STOP_GRACE_SECS: EnvVar = EnvVar {
    name: "BRUTOR_GATEWAY_STOP_GRACE_SECS",
    kind: Kind::Integer,
    default: Some("120"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "How long the gateway takes at most to stop, in seconds, from the stop signal \
                  (SIGTERM) on. It takes no new connection, lets the calls in progress finish \
                  for all but the last 30 seconds, and uses those to write the audit and usage \
                  rows it still holds in memory. A call still open then is cut, and recorded as \
                  interrupted by the next start. With nothing in progress it stops at once. \
                  Whatever stops the process must wait as long: the packages give the container \
                  the same value (stop_grace_period), the Helm chart the pod \
                  (terminationGracePeriodSeconds). Raise it when calls run longer.",
    example: "600",
    accepted: "a whole number from 40 to 3600",
};

pub static BRUTOR_GATEWAY_PUBLIC_URL: EnvVar = EnvVar {
    name: "BRUTOR_GATEWAY_PUBLIC_URL",
    kind: Kind::Url,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "URL at which browsers and agents reach the gateway: the base of the OAuth \
                  metadata, redirect URIs and the MCP endpoints it advertises. Unset: \
                  http://localhost:<port of BRUTOR_GATEWAY_LISTEN_ADDR>.",
    example: "https://gateway.example.com",
    accepted: "an http:// or https:// URL",
};

pub static BRUTOR_METRICS_ENABLED: EnvVar = EnvVar {
    name: "BRUTOR_METRICS_ENABLED",
    kind: Kind::Boolean,
    default: Some("false"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Records Prometheus metrics and serves them at /metrics on \
                  BRUTOR_METRICS_LISTEN_ADDR. Off: nothing is recorded and that listener is \
                  not opened.",
    example: "true",
    accepted: "true, false, 1, 0, yes, no, on, off",
};

pub static BRUTOR_METRICS_LISTEN_ADDR: EnvVar = EnvVar {
    name: "BRUTOR_METRICS_LISTEN_ADDR",
    kind: Kind::SocketAddr,
    default: Some("127.0.0.1:9464"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Address of the /metrics listener, apart from the public one. Bound only when \
                  BRUTOR_METRICS_ENABLED is true. It has no authentication: the default is \
                  loopback only. To let a Prometheus on another host (or another container) \
                  scrape it, set 0.0.0.0:9464 and keep the port on a private network; never \
                  publish it.",
    example: "0.0.0.0:9464",
    accepted: "host:port",
};

pub static BRUTOR_CORS_ORIGINS: EnvVar = EnvVar {
    name: "BRUTOR_CORS_ORIGINS",
    kind: Kind::List,
    default: None,
    required: true,
    secret: false,
    edition: Edition::Both,
    description: "The installation's own browser pages (the Portal, the Admin Console): the \
                  origins that may call every route cross-origin with the browser's cookies. \
                  Any other origin may read only the protocol routes, without cookies. The \
                  Control Plane reads the same variable. No default.",
    example: "https://admin.example.com,https://portal.example.com",
    accepted: "comma-separated origins: http:// or https://, a lower-case host, an optional \
               port, no path (not even /), no wildcard",
};

pub static BRUTOR_TRUSTED_PROXIES: EnvVar = EnvVar {
    name: "BRUTOR_TRUSTED_PROXIES",
    kind: Kind::List,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Reverse proxies whose X-Forwarded-For is believed. A request's client IP (audit \
                  rows, the request log, run and agent identities) is the connecting address \
                  unless that address is listed; then it is the right-most X-Forwarded-For \
                  address that is not itself listed. Forwarded and X-Real-IP are never read, \
                  and no URL is built from a request: OAuth metadata and redirect URIs come \
                  from BRUTOR_GATEWAY_PUBLIC_URL. Unset: no forwarded header is believed, and \
                  behind a reverse proxy its address is recorded. The Control Plane reads the \
                  same variable.",
    example: "10.0.0.0/8,192.168.1.10",
    accepted: crate::services::trusted_proxies::ACCEPTED,
};

pub static BRUTOR_TRUSTED_PROXIES_STRICT_ENABLED: EnvVar = EnvVar {
    name: "BRUTOR_TRUSTED_PROXIES_STRICT_ENABLED",
    kind: Kind::Boolean,
    default: Some("false"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Refuse, with 400 forwarded_header_from_untrusted_peer, a request that carries a \
                  forwarded header (X-Forwarded-For, Forwarded, X-Real-IP, True-Client-IP, \
                  CF-Connecting-IP, X-Forwarded-Client-Cert) from a connecting address that is \
                  not in BRUTOR_TRUSTED_PROXIES, instead of recording that address as the \
                  caller. Off: such a request is served, counted in \
                  brutor_forwarded_headers_untrusted_peer_total and raised as an Identity item \
                  in the Assurance Inbox. Leave it off where callers reach the gateway directly \
                  through proxies of their own. The Control Plane reads the same variable.",
    example: "true",
    accepted: "true, false, 1, 0, yes, no, on, off",
};

// ── TLS listeners: mTLS (workloads) and proxy (a pinned terminating proxy) ──

pub static BRUTOR_GATEWAY_MTLS_LISTEN_ADDR: EnvVar = EnvVar {
    name: "BRUTOR_GATEWAY_MTLS_LISTEN_ADDR",
    kind: Kind::SocketAddr,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Address of the mutual-TLS listener: every /v1 route, a client certificate (a \
                  workload's X.509-SVID) required in a TLS 1.3 handshake. Unset: no such \
                  listener, and nothing of it runs.",
    example: "0.0.0.0:8443",
    accepted: "host:port",
};

pub static BRUTOR_GATEWAY_MTLS_CERT_FILE: EnvVar = EnvVar {
    name: "BRUTOR_GATEWAY_MTLS_CERT_FILE",
    kind: Kind::Path,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "PEM certificate chain (leaf first) the mTLS listener presents. Required with \
                  BRUTOR_GATEWAY_MTLS_LISTEN_ADDR, refused without it. Re-read when the file \
                  changes (looked at every 60 s); a change that does not parse keeps the current \
                  certificate.",
    example: "/run/brutor/tls/svid.pem",
    accepted: "a path to a readable PEM file",
};

pub static BRUTOR_GATEWAY_MTLS_KEY_FILE: EnvVar = EnvVar {
    name: "BRUTOR_GATEWAY_MTLS_KEY_FILE",
    kind: Kind::Path,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "PEM private key (PKCS#8, SEC1 or PKCS#1) of BRUTOR_GATEWAY_MTLS_CERT_FILE's \
                  leaf. Required with BRUTOR_GATEWAY_MTLS_LISTEN_ADDR. The file is a secret; its \
                  path is not. Re-read with the certificate.",
    example: "/run/brutor/tls/svid_key.pem",
    accepted: "a path to a readable PEM file",
};

pub static BRUTOR_GATEWAY_MTLS_PUBLIC_URL: EnvVar = EnvVar {
    name: "BRUTOR_GATEWAY_MTLS_PUBLIC_URL",
    kind: Kind::Url,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "URL at which agents reach the mTLS listener: the base of the DPoP htu of \
                  requests on it. Must be https. Unset: https://localhost:<port of \
                  BRUTOR_GATEWAY_MTLS_LISTEN_ADDR>. Refused without the listen address.",
    example: "https://gateway.example.com:8443",
    accepted: "an https:// URL",
};

pub static BRUTOR_GATEWAY_MTLS_HANDSHAKE_TIMEOUT_MS: EnvVar = EnvVar {
    name: "BRUTOR_GATEWAY_MTLS_HANDSHAKE_TIMEOUT_MS",
    kind: Kind::Integer,
    default: Some("10000"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Advanced. A TLS handshake of the mTLS or proxy listener not finished in this \
                  many milliseconds is dropped. Read and checked even when no TLS listener is \
                  configured.",
    example: "15000",
    accepted: "a whole number from 1000 to 60000",
};

pub static BRUTOR_GATEWAY_MTLS_MAX_HANDSHAKES_IN_FLIGHT: EnvVar = EnvVar {
    name: "BRUTOR_GATEWAY_MTLS_MAX_HANDSHAKES_IN_FLIGHT",
    kind: Kind::Integer,
    default: Some("512"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Advanced. TLS handshakes in progress per TLS listener (mTLS and proxy, each \
                  its own); a TCP connection over it is closed at once. Read and checked even \
                  when no TLS listener is configured.",
    example: "1024",
    accepted: "a whole number from 16 to 65536",
};

pub static BRUTOR_GATEWAY_MTLS_MAX_CONNECTIONS: EnvVar = EnvVar {
    name: "BRUTOR_GATEWAY_MTLS_MAX_CONNECTIONS",
    kind: Kind::Integer,
    default: Some("10000"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Advanced. Established TLS connections per TLS listener (mTLS and proxy, each \
                  its own); a new TCP connection over it is closed at once. Read and checked \
                  even when no TLS listener is configured.",
    example: "20000",
    accepted: "a whole number from 64 to 1000000",
};

pub static BRUTOR_GATEWAY_MTLS_MAX_CHAIN_CERTIFICATES: EnvVar = EnvVar {
    name: "BRUTOR_GATEWAY_MTLS_MAX_CHAIN_CERTIFICATES",
    kind: Kind::Integer,
    default: Some("5"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Advanced. Certificates a client may present in a TLS handshake (leaf and \
                  intermediates, a presented root counted); a longer chain fails the handshake. \
                  A forwarded certificate chain is held to the same limit. Read and checked even \
                  when no TLS listener is configured.",
    example: "4",
    accepted: "a whole number from 2 to 10",
};

pub static BRUTOR_GATEWAY_MTLS_MAX_CERTIFICATE_BYTES: EnvVar = EnvVar {
    name: "BRUTOR_GATEWAY_MTLS_MAX_CERTIFICATE_BYTES",
    kind: Kind::Integer,
    default: Some("16384"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Advanced. DER size in bytes of one presented client certificate; a larger one \
                  fails the handshake. A forwarded chain is held to the same limit. Read and \
                  checked even when no TLS listener is configured.",
    example: "8192",
    accepted: "a whole number from 4096 to 65536",
};

pub static BRUTOR_GATEWAY_MTLS_MAX_CHAIN_BYTES: EnvVar = EnvVar {
    name: "BRUTOR_GATEWAY_MTLS_MAX_CHAIN_BYTES",
    kind: Kind::Integer,
    default: Some("49152"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Advanced. DER size in bytes of a presented client certificate chain; must be \
                  at least BRUTOR_GATEWAY_MTLS_MAX_CERTIFICATE_BYTES. A forwarded chain is held \
                  to the same limit. Read and checked even when no TLS listener is configured.",
    example: "32768",
    accepted: "a whole number from 8192 to 196608",
};

pub static BRUTOR_FORWARDED_CLIENT_CERT: EnvVar = EnvVar {
    name: "BRUTOR_FORWARDED_CLIENT_CERT",
    kind: Kind::String,
    default: Some("off"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Which forwarded client-certificate header is believed: off (none) or envoy \
                  (X-Forwarded-Client-Cert, which the terminating proxy must strip from clients and set). \
                  Honoured only on the gateway's proxy listener (BRUTOR_GATEWAY_PROXY_LISTEN_ADDR), from a \
                  pinned proxy whose address is in BRUTOR_TRUSTED_PROXIES, while the \
                  forwarded-certificate self-test passes; ignored on every other listener. envoy \
                  needs the gateway's proxy listener and BRUTOR_TRUSTED_PROXIES.",
    example: "envoy",
    accepted: "off or envoy",
};

pub static BRUTOR_GATEWAY_PROXY_LISTEN_ADDR: EnvVar = EnvVar {
    name: "BRUTOR_GATEWAY_PROXY_LISTEN_ADDR",
    kind: Kind::SocketAddr,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Address of the gateway's proxy listener: every /v1 route, over TLS 1.3, for a \
                  terminating proxy that presents a pinned client certificate \
                  (BRUTOR_GATEWAY_PROXY_CLIENT_IDS_FILE). The only listener where a forwarded client \
                  certificate is read. Unset: no such listener; set, \
                  BRUTOR_FORWARDED_CLIENT_CERT must not be off.",
    example: "0.0.0.0:8445",
    accepted: "host:port",
};

pub static BRUTOR_GATEWAY_PROXY_CERT_FILE: EnvVar = EnvVar {
    name: "BRUTOR_GATEWAY_PROXY_CERT_FILE",
    kind: Kind::Path,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "PEM certificate chain (leaf first) the gateway's proxy listener presents to the terminating proxy. \
                  Required with BRUTOR_GATEWAY_PROXY_LISTEN_ADDR, refused without it. Re-read \
                  when the file changes (looked at every 60 s).",
    example: "/run/brutor/tls/proxy-listener.pem",
    accepted: "a path to a readable PEM file",
};

pub static BRUTOR_GATEWAY_PROXY_KEY_FILE: EnvVar = EnvVar {
    name: "BRUTOR_GATEWAY_PROXY_KEY_FILE",
    kind: Kind::Path,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "PEM private key of BRUTOR_GATEWAY_PROXY_CERT_FILE's leaf. Required with \
                  BRUTOR_GATEWAY_PROXY_LISTEN_ADDR. The file is a secret; its path is not.",
    example: "/run/brutor/tls/proxy-listener_key.pem",
    accepted: "a path to a readable PEM file",
};

pub static BRUTOR_GATEWAY_PROXY_CLIENT_CA_FILE: EnvVar = EnvVar {
    name: "BRUTOR_GATEWAY_PROXY_CLIENT_CA_FILE",
    kind: Kind::Path,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "PEM file of 1 to 50 CA certificates the proxies' client certificates must \
                  chain to (client authentication). Required with \
                  BRUTOR_GATEWAY_PROXY_LISTEN_ADDR. Re-read when the file changes (looked at \
                  every 60 s); a change that does not parse keeps the previous set.",
    example: "/run/brutor/tls/proxy-ca.pem",
    accepted: "a path to a readable PEM file of CA certificates",
};

pub static BRUTOR_GATEWAY_PROXY_CLIENT_IDS_FILE: EnvVar = EnvVar {
    name: "BRUTOR_GATEWAY_PROXY_CLIENT_IDS_FILE",
    kind: Kind::Path,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "File of the proxies the gateway's proxy listener accepts, by their client \
                  certificate: one pin per line, uri:<URI SAN>, dns:<DNS SAN, lower case> or \
                  x5t#S256:<base64url SHA-256 of the certificate>; blank lines and lines starting \
                  with # are ignored; 1 to 256 pins. A certificate that chains to \
                  BRUTOR_GATEWAY_PROXY_CLIENT_CA_FILE but matches none fails the handshake. \
                  Required with BRUTOR_GATEWAY_PROXY_LISTEN_ADDR. Re-read when the file changes \
                  (looked at every 60 s): new handshakes use the new pins, and an open connection \
                  whose proxy is no longer pinned has its next request refused and is closed; a \
                  change that does not parse keeps the current pins.",
    example: "/run/brutor/tls/proxy-pins.txt",
    accepted: "a path to a readable file of pins, one per line",
};

pub static BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_URL: EnvVar = EnvVar {
    name: "BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_URL",
    kind: Kind::Url,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Where the forwarded-certificate self-test enters the terminating proxy: a URL that reaches \
                  this gateway through the terminating proxy and the gateway's proxy listener. Unset: \
                  BRUTOR_GATEWAY_PUBLIC_URL. Refused while BRUTOR_FORWARDED_CLIENT_CERT is off.",
    example: "https://envoy.internal:8443",
    accepted: "an http:// or https:// URL",
};

pub static BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_CERT_FILE: EnvVar = EnvVar {
    name: "BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_CERT_FILE",
    kind: Kind::Path,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "PEM client certificate the forwarded-certificate self-test presents to the \
                  proxy; the self-test passes only when that proxy forwards exactly it in place \
                  of a forged header. Unset: the mTLS listener's server certificate when that \
                  listener is configured; with neither, BRUTOR_FORWARDED_CLIENT_CERT=envoy is \
                  refused. Needs BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_KEY_FILE.",
    example: "/run/brutor/tls/self-test.pem",
    accepted: "a path to a readable PEM file",
};

pub static BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_KEY_FILE: EnvVar = EnvVar {
    name: "BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_KEY_FILE",
    kind: Kind::Path,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "PEM private key of BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_CERT_FILE; set both \
                  or neither. The file is a secret; its path is not.",
    example: "/run/brutor/tls/self-test_key.pem",
    accepted: "a path to a readable PEM file",
};

// ── AWS STS (the token exchange's aws_iam subjects) ───────────────────────

pub static BRUTOR_AWS_STS_PARTITIONS: EnvVar = EnvVar {
    name: "BRUTOR_AWS_STS_PARTITIONS",
    kind: Kind::List,
    default: Some("aws"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The AWS partitions whose STS endpoints the token exchange sends signed \
                  GetCallerIdentity requests to: aws (commercial), aws-us-gov (GovCloud), aws-cn \
                  (China). A request signed for an endpoint of another partition is refused \
                  with aws_sts_endpoint_not_allowed, and the caller's role must be of the \
                  endpoint's partition.",
    example: "aws,aws-us-gov",
    accepted: crate::services::token_service::aws_sts::PARTITIONS_ACCEPTED,
};

pub static BRUTOR_AWS_STS_FIPS_ENABLED: EnvVar = EnvVar {
    name: "BRUTOR_AWS_STS_FIPS_ENABLED",
    kind: Kind::Boolean,
    default: Some("false"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Accept only FIPS STS endpoints: sts-fips.<region>.amazonaws.com in the \
                  commercial partition, the regional endpoints in GovCloud. China has none, so \
                  BRUTOR_AWS_STS_PARTITIONS may not be aws-cn alone.",
    example: "true",
    accepted: "true, false, 1, 0, yes, no, on, off",
};

pub static BRUTOR_AWS_STS_MAX_IN_FLIGHT: EnvVar = EnvVar {
    name: "BRUTOR_AWS_STS_MAX_IN_FLIGHT",
    kind: Kind::Integer,
    default: Some("16"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Advanced. The most STS calls the token exchange runs at once in one gateway \
                  process. A call past it waits in the queue (BRUTOR_AWS_STS_MAX_QUEUED).",
    example: "32",
    accepted: "a whole number, 1 or more",
};

pub static BRUTOR_AWS_STS_MAX_QUEUED: EnvVar = EnvVar {
    name: "BRUTOR_AWS_STS_MAX_QUEUED",
    kind: Kind::Integer,
    default: Some("64"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Advanced. The most STS calls that wait, first come first served, for one of \
                  the BRUTOR_AWS_STS_MAX_IN_FLIGHT slots. A call that finds the queue full is \
                  refused with 503 token_service_unavailable. 0: no queue.",
    example: "128",
    accepted: "a whole number, 0 or more",
};

pub static BRUTOR_AWS_STS_QUEUE_TIMEOUT_MS: EnvVar = EnvVar {
    name: "BRUTOR_AWS_STS_QUEUE_TIMEOUT_MS",
    kind: Kind::Integer,
    default: Some("2000"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Advanced. How long, in milliseconds, an STS call waits in the queue for a slot \
                  before it is refused with 503 token_service_unavailable.",
    example: "5000",
    accepted: "a whole number of milliseconds, 1 or more",
};

// ── database and Redis ─────────────────────────────────────────────────────

pub static DATABASE_URL: EnvVar = EnvVar {
    name: "DATABASE_URL",
    kind: Kind::Url,
    default: None,
    required: true,
    secret: true,
    edition: Edition::Both,
    description: "PostgreSQL connection string of the database the Control Plane created and \
                  migrated. The gateway reads its configuration there and never alters the \
                  schema.",
    example: "postgresql://<user>:<password>@localhost:5432/<database>",
    accepted: "a postgresql:// URL",
};

pub static BRUTOR_GATEWAY_DB_POOL_SIZE: EnvVar = EnvVar {
    name: "BRUTOR_GATEWAY_DB_POOL_SIZE",
    kind: Kind::Integer,
    default: Some("20"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Advanced. Most connections the gateway's PostgreSQL pool opens. The Control \
                  Plane reads the same variable to cap its bulk operations against the gateway.",
    example: "50",
    accepted: "a whole number, 1 or more",
};

pub static BRUTOR_TOOL_PRICE_CEILING_USD: EnvVar = EnvVar {
    name: "BRUTOR_TOOL_PRICE_CEILING_USD",
    kind: Kind::Integer,
    default: Some("100000"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The highest maximum price per call any tenant may set, in US dollars: a \
                  declared price (an MCP tool, resource or prompt, a skill, an agent task) \
                  above it is refused when it is called, whatever the tenant's own maximum \
                  (Settings, default 1000). Must be the Control Plane's value.",
    example: "100000",
    accepted: "a whole number of US dollars, 1 to 1000000000",
};

pub static REDIS_URL: EnvVar = EnvVar {
    name: "REDIS_URL",
    kind: Kind::Url,
    default: None,
    required: true,
    secret: true,
    edition: Edition::Both,
    description: "Redis (or Valkey) the gateway enforces every usage limit on and listens on \
                  for cache invalidation from the Control Plane. The gateway does not start \
                  without it. The Control Plane must use the same Redis. rediss:// connects \
                  with TLS, verified against the system's root certificates. Run it with \
                  maxmemory-policy noeviction: an evicted counter silently resets its limit, \
                  and the gateway is not ready on any other policy.",
    example: "redis://<host>:6379/0",
    accepted: "a redis:// or rediss:// URL",
};

pub static BRUTOR_REDIS_MAXMEMORY_POLICY: EnvVar = EnvVar {
    name: "BRUTOR_REDIS_MAXMEMORY_POLICY",
    kind: Kind::String,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The maxmemory-policy of the Redis at REDIS_URL, as the operator states it, for \
                  a managed Redis that refuses CONFIG GET (ElastiCache, Memorystore, Azure \
                  Cache): set it to noeviction once you have confirmed the server runs so. The \
                  gateway reads the policy itself where the server lets it, and the policy the \
                  server reports wins over this statement. Unless the policy is noeviction, \
                  read or stated, the gateway is not ready (/ready answers 503) and /health \
                  says why.",
    example: "noeviction",
    accepted: "a Redis maxmemory-policy; only noeviction makes the gateway ready",
};

pub static BRUTOR_LIMITS_WITHOUT_REDIS: EnvVar = EnvVar {
    name: "BRUTOR_LIMITS_WITHOUT_REDIS",
    kind: Kind::String,
    default: Some("refuse"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "What a gateway replica does with the calls whose usage limits it must admit \
                  while the Redis at REDIS_URL cannot be reached. refuse: they are refused with \
                  503 (limits_unavailable), /ready answers 503 and a critical system alert is \
                  raised. divide_by_replicas: each replica admits them on its own, against the \
                  headroom it last saw on each shared counter divided by the number of live \
                  replicas (a counter it never saw starts from the durable ledgers, usage_logs \
                  for a quota and the audit trail for a run's limits; one no ledger read knows \
                  is refused); /ready answers 200 with status degraded, every audit row so admitted carries pre_action_state.limits_store, \
                  and the alert is raised too. Either way the shared counters are used again at \
                  Redis's first answer.",
    example: "refuse",
    accepted: "refuse or divide_by_replicas",
};

pub static BRUTOR_EXTRA_CA_FILE: EnvVar = EnvVar {
    name: "BRUTOR_EXTRA_CA_FILE",
    kind: Kind::Path,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "PEM file of one or more certificate authorities trusted in addition to the \
                  system's root certificates, by every outbound TLS connection the gateway \
                  makes itself: Redis (a rediss:// REDIS_URL), identity providers' JWKS and \
                  OIDC discovery, MCP servers, models, webhooks, witnesses, the skill runner, \
                  the media store on S3 or an S3-compatible store, the OTLP collector of an \
                  https OTEL_EXPORTER_OTLP_ENDPOINT and, in the Enterprise Edition, Qdrant. \
                  The packages (and the \
                  Enterprise Edition's Helm chart) set it to the CA they make per installation, which signs their \
                  Valkey's certificate (and the SPIRE OIDC Discovery Provider's), followed by \
                  the operator's own. Unset: the system's roots only. Refused when the file \
                  holds no certificate.",
    example: "/run/brutor/ca/ca.crt",
    accepted: "a path to a PEM file with one or more certificates",
};

// ── tokens and secrets ─────────────────────────────────────────────────────

pub static BRUTOR_OAUTH_REFRESH_TOKEN_LIFETIME_SECS: EnvVar = EnvVar {
    name: "BRUTOR_OAUTH_REFRESH_TOKEN_LIFETIME_SECS",
    kind: Kind::Integer,
    default: Some("2592000"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Absolute lifetime, in seconds, of a grant of the OAuth facade (the MCP \
                  authorization server): its refresh tokens expire this long after the \
                  authorization code was redeemed, however often they are rotated, and the \
                  client then authorizes again. At most 90 days; 30 days by default.",
    example: "1209600",
    accepted: "a whole number of seconds, 1 to 7776000",
};

pub static JWT_EXPIRES_IN_SECS: EnvVar = EnvVar {
    name: "JWT_EXPIRES_IN_SECS",
    kind: Kind::Integer,
    default: Some("3600"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Lifetime, in seconds, of the tokens the gateway issues (MCP OAuth exchange; \
                  portal sessions in the Enterprise Edition). At most one day: the keyring keeps \
                  a retired key version verifying that long. Only the gateway reads it: the \
                  Control Plane's administrator sessions live a fixed eight hours.",
    example: "7200",
    accepted: "a whole number of seconds, 1 to 86400",
};

pub static ENCRYPTION_KEY: EnvVar = EnvVar {
    name: "ENCRYPTION_KEY",
    kind: Kind::String,
    default: None,
    required: true,
    secret: true,
    edition: Edition::Both,
    description: "Decrypts the credentials the Control Plane stored (provider keys, OAuth \
                  tokens, client secrets) and keys the gateway's own derived secrets. Must \
                  equal the Control Plane's ENCRYPTION_KEY. A value from an example file is \
                  refused.",
    example: "<output of: openssl rand -hex 32>",
    accepted: "at least 32 characters, not a placeholder",
};

pub static BRUTOR_KEYRING_RELOAD_SECS: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_RELOAD_SECS",
    kind: Kind::Integer,
    default: Some("30"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "How often the gateway reads the key table (keyring_versions) again to pick up \
                  a key rotation. A staged key version activates at least 300 seconds after it \
                  is staged, which covers two intervals of every component.",
    example: "30",
    accepted: "a whole number of seconds, 1 to 120",
};

pub static BRUTOR_KEYRING_REENCRYPT_SECS: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_REENCRYPT_SECS",
    kind: Kind::Integer,
    default: Some("300"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "How often the gateway re-encrypts the stored values it writes that are not \
                  under the encrypting key version (one process of the installation at a time, \
                  the Control Plane's re-encryption job included).",
    example: "300",
    accepted: "a whole number of seconds, 1 or more",
};

// The keyring's key backends, read by `services::encryption::maintenance`
// into `brutor_keyring::providers::Settings` (the same variables in every
// component; `providers::ENV_NAMES`).

pub static BRUTOR_KEYRING_BACKEND: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_BACKEND",
    kind: Kind::String,
    default: Some("local"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The key backend that wraps the keyring's root keys: new key versions and re- \
                  wraps go under it. local derives the key-encryption key from ENCRYPTION_KEY in \
                  the process; aws-kms, gcp-kms, azure-key-vault, vault-transit and pkcs11 keep \
                  it in AWS KMS, Google Cloud KMS, Azure Key Vault or Managed HSM, HashiCorp \
                  Vault Transit or a PKCS#11 token (an HSM), where it never leaves. The backend \
                  named must be configured (its key variable set). Every component of an \
                  installation sets the same backends.",
    example: "aws-kms",
    accepted: "local, aws-kms, gcp-kms, azure-key-vault, vault-transit or pkcs11",
};

pub static BRUTOR_KEYRING_REQUIRE_HSM_ENABLED: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_REQUIRE_HSM_ENABLED",
    kind: Kind::Boolean,
    default: Some("false"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Refuse the start when a configured provider backend's key is not in a hardware \
                  security module (a Cloud KMS SOFTWARE key, a Key Vault RSA key, a Vault \
                  Transit key, a software PKCS#11 slot). Needs a provider backend.",
    example: "true",
    accepted: "true, false, 1, 0, yes, no, on, off",
};

pub static BRUTOR_KEYRING_BACKEND_HEALTH_SECS: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_BACKEND_HEALTH_SECS",
    kind: Kind::Integer,
    default: Some("60"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Advanced. How often each configured key backend is checked (its key answers, \
                  is enabled and fit, and a probe value wraps and unwraps). The result is shown \
                  under Settings, Keys and in the health report; a backend that is down stops a \
                  key rotation, never a request.",
    example: "60",
    accepted: "a whole number of seconds, 10 to 3600",
};

pub static BRUTOR_KEYRING_AWS_KMS_KEY_ID: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_AWS_KMS_KEY_ID",
    kind: Kind::String,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The AWS KMS key that wraps the keyring's roots: a key ARN, an alias ARN, a key \
                  id or alias/<name> (a symmetric ENCRYPT_DECRYPT key). Set: the aws-kms backend \
                  is configured. Credentials: the AWS SDK's chain (environment, profile, web \
                  identity, the ECS task role, the instance role).",
    example: "arn:aws:kms:eu-west-1:123456789012:alias/brutor-keyring",
    accepted: "a key ARN, alias ARN, key id or alias/<name>",
};

pub static BRUTOR_KEYRING_AWS_KMS_REGION: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_AWS_KMS_REGION",
    kind: Kind::String,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The region of the AWS KMS key. Unset: the region of the key's ARN, else the \
                  AWS SDK's region.",
    example: "eu-west-1",
    accepted: "a region name",
};

pub static BRUTOR_KEYRING_AWS_KMS_ENDPOINT: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_AWS_KMS_ENDPOINT",
    kind: Kind::Url,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Advanced. The AWS KMS endpoint (a VPC endpoint, a FIPS endpoint). Unset: the \
                  region's public endpoint.",
    example: "https://kms-fips.eu-west-1.amazonaws.com",
    accepted: "an http:// or https:// URL",
};

pub static BRUTOR_KEYRING_AWS_KMS_PREVIOUS_KEYS: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_AWS_KMS_PREVIOUS_KEYS",
    kind: Kind::List,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Key ARNs the aws-kms backend still unwraps under, besides its key: the keys \
                  roots were wrapped under before a move to another key, until the re-wrap is \
                  done. A key not listed (and not the configured one) is refused.",
    example: "arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab",
    accepted: "comma-separated key ARNs",
};

pub static BRUTOR_KEYRING_GCP_KMS_KEY: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_GCP_KMS_KEY",
    kind: Kind::String,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The Google Cloud KMS key that wraps the keyring's roots: \
                  projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key> \
                  (purpose ENCRYPT_DECRYPT; protection level HSM keeps it in Cloud HSM). Set: \
                  the gcp-kms backend is configured.",
    example: "projects/acme/locations/europe-west1/keyRings/brutor/cryptoKeys/keyring",
    accepted: "a CryptoKey resource name",
};

pub static BRUTOR_KEYRING_GCP_KMS_ENDPOINT: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_GCP_KMS_ENDPOINT",
    kind: Kind::Url,
    default: Some("https://cloudkms.googleapis.com"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Advanced. The Cloud KMS endpoint (a Private Service Connect endpoint, a \
                  regional endpoint).",
    example: "https://cloudkms.googleapis.com",
    accepted: "an http:// or https:// URL",
};

pub static BRUTOR_KEYRING_GCP_CREDENTIALS_FILE: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_GCP_CREDENTIALS_FILE",
    kind: Kind::Path,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The Google credentials file of the gcp-kms backend: a service account key, an \
                  authorized user, or an external account (workload identity federation, with a \
                  file- or URL-sourced subject token). Unset: the metadata server (GCE, GKE \
                  workload identity, Cloud Run).",
    example: "/run/secrets/gcp-kms-credentials.json",
    accepted: "a readable file",
};

pub static BRUTOR_KEYRING_GCP_KMS_PREVIOUS_KEYS: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_GCP_KMS_PREVIOUS_KEYS",
    kind: Kind::List,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "CryptoKey resource names the gcp-kms backend still unwraps under, besides its \
                  key, until a re-wrap to the new key is done.",
    example: "projects/acme/locations/europe-west1/keyRings/brutor/cryptoKeys/keyring-2025",
    accepted: "comma-separated CryptoKey resource names",
};

pub static BRUTOR_KEYRING_AZURE_KEY_ID: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_AZURE_KEY_ID",
    kind: Kind::Url,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The Azure Key Vault or Managed HSM key that wraps the keyring's roots: \
                  https://<vault>/keys/<name>, optionally with /<version> (an RSA or RSA-HSM key \
                  permitting wrapKey and unwrapKey). Without a version, new wraps use the key's \
                  current version. Set: the azure-key-vault backend is configured.",
    example: "https://acme-brutor.vault.azure.net/keys/keyring",
    accepted: "https://<vault>/keys/<name>[/<version>]",
};

pub static BRUTOR_KEYRING_AZURE_TENANT_ID: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_AZURE_TENANT_ID",
    kind: Kind::String,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The Entra ID tenant of the azure-key-vault backend's client secret, \
                  certificate or federated token. A managed identity needs none.",
    example: "00000000-0000-0000-0000-000000000000",
    accepted: "a tenant id",
};

pub static BRUTOR_KEYRING_AZURE_CLIENT_ID: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_AZURE_CLIENT_ID",
    kind: Kind::String,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The Entra ID application (client) id of the azure-key-vault backend; with a \
                  managed identity, the client id of a user-assigned identity (unset: the \
                  system-assigned one).",
    example: "00000000-0000-0000-0000-000000000000",
    accepted: "a client id",
};

pub static BRUTOR_KEYRING_AZURE_CLIENT_SECRET: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_AZURE_CLIENT_SECRET",
    kind: Kind::String,
    default: None,
    required: false,
    secret: true,
    edition: Edition::Both,
    description: "The client secret of the azure-key-vault backend's application. One of this, \
                  BRUTOR_KEYRING_AZURE_CLIENT_CERTIFICATE_FILE or \
                  BRUTOR_KEYRING_AZURE_FEDERATED_TOKEN_FILE; none of them: the managed identity.",
    example: "<client secret>",
    accepted: "the application's client secret",
};

pub static BRUTOR_KEYRING_AZURE_CLIENT_CERTIFICATE_FILE: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_AZURE_CLIENT_CERTIFICATE_FILE",
    kind: Kind::Path,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "A PEM file with the application's certificate and its RSA private key: the \
                  azure-key-vault backend signs in with a client assertion.",
    example: "/run/secrets/azure-kv-client.pem",
    accepted: "a readable PEM file",
};

pub static BRUTOR_KEYRING_AZURE_FEDERATED_TOKEN_FILE: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_AZURE_FEDERATED_TOKEN_FILE",
    kind: Kind::Path,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "A token file the platform keeps current (AKS workload identity): the azure- \
                  key-vault backend signs in with it as a federated credential. Read at every \
                  sign-in.",
    example: "/var/run/secrets/azure/tokens/azure-identity-token",
    accepted: "a file path",
};

pub static BRUTOR_KEYRING_AZURE_AUTHORITY_HOST: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_AZURE_AUTHORITY_HOST",
    kind: Kind::Url,
    default: Some("https://login.microsoftonline.com"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Advanced. The Entra ID authority (a sovereign cloud's: \
                  https://login.microsoftonline.us, https://login.chinacloudapi.cn).",
    example: "https://login.microsoftonline.com",
    accepted: "an https:// URL",
};

pub static BRUTOR_KEYRING_AZURE_PREVIOUS_KEYS: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_AZURE_PREVIOUS_KEYS",
    kind: Kind::List,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Key URLs the azure-key-vault backend still unwraps under, besides its key, \
                  until a re-wrap to the new key is done. Every version of a listed key without \
                  a version is trusted.",
    example: "https://acme-brutor.vault.azure.net/keys/keyring-2025",
    accepted: "comma-separated key URLs",
};

pub static BRUTOR_KEYRING_VAULT_ADDR: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_VAULT_ADDR",
    kind: Kind::Url,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The HashiCorp Vault (or OpenBao) server of the vault-transit backend.",
    example: "https://vault.internal:8200",
    accepted: "an http:// or https:// URL",
};

pub static BRUTOR_KEYRING_VAULT_NAMESPACE: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_VAULT_NAMESPACE",
    kind: Kind::String,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The Vault Enterprise namespace of the vault-transit backend. Unset: none.",
    example: "brutor",
    accepted: "a namespace path",
};

pub static BRUTOR_KEYRING_VAULT_TRANSIT_MOUNT: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_VAULT_TRANSIT_MOUNT",
    kind: Kind::String,
    default: Some("transit"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The mount path of the Transit secrets engine.",
    example: "transit",
    accepted: "a mount path",
};

pub static BRUTOR_KEYRING_VAULT_TRANSIT_KEY: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_VAULT_TRANSIT_KEY",
    kind: Kind::String,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The Transit key that wraps the keyring's roots: an aes256-gcm96, aes128-gcm96 \
                  or chacha20-poly1305 key that is not exportable (or a Vault Enterprise managed \
                  key, in an HSM). Set: the vault-transit backend is configured.",
    example: "brutor-keyring",
    accepted: "a key name",
};

pub static BRUTOR_KEYRING_VAULT_TOKEN: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_VAULT_TOKEN",
    kind: Kind::String,
    default: None,
    required: false,
    secret: true,
    edition: Edition::Both,
    description: "A Vault token for the vault-transit backend. Exactly one way to log in: this, \
                  BRUTOR_KEYRING_VAULT_TOKEN_FILE, AppRole \
                  (BRUTOR_KEYRING_VAULT_APPROLE_ROLE_ID) or Kubernetes \
                  (BRUTOR_KEYRING_VAULT_KUBERNETES_ROLE).",
    example: "<vault token>",
    accepted: "a Vault token",
};

pub static BRUTOR_KEYRING_VAULT_TOKEN_FILE: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_VAULT_TOKEN_FILE",
    kind: Kind::Path,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "A file holding a Vault token another process keeps current (Vault Agent's \
                  sink); read again at every log-in.",
    example: "/vault/secrets/token",
    accepted: "a file path",
};

pub static BRUTOR_KEYRING_VAULT_APPROLE_ROLE_ID: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_VAULT_APPROLE_ROLE_ID",
    kind: Kind::String,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The AppRole role id the vault-transit backend logs in with (with \
                  BRUTOR_KEYRING_VAULT_APPROLE_SECRET_ID_FILE).",
    example: "00000000-0000-0000-0000-000000000000",
    accepted: "a role id",
};

pub static BRUTOR_KEYRING_VAULT_APPROLE_SECRET_ID_FILE: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_VAULT_APPROLE_SECRET_ID_FILE",
    kind: Kind::Path,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "A file holding the AppRole secret id; read at every log-in.",
    example: "/run/secrets/vault-secret-id",
    accepted: "a readable file",
};

pub static BRUTOR_KEYRING_VAULT_KUBERNETES_ROLE: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_VAULT_KUBERNETES_ROLE",
    kind: Kind::String,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The Vault Kubernetes auth role the vault-transit backend logs in with, \
                  presenting the pod's service account token.",
    example: "brutor",
    accepted: "a role name",
};

pub static BRUTOR_KEYRING_VAULT_KUBERNETES_TOKEN_FILE: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_VAULT_KUBERNETES_TOKEN_FILE",
    kind: Kind::Path,
    default: Some("/var/run/secrets/kubernetes.io/serviceaccount/token"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Advanced. The service account token the Kubernetes log-in presents.",
    example: "/var/run/secrets/kubernetes.io/serviceaccount/token",
    accepted: "a file path",
};

pub static BRUTOR_KEYRING_VAULT_AUTH_MOUNT: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_VAULT_AUTH_MOUNT",
    kind: Kind::String,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Advanced. The mount path of the AppRole or Kubernetes auth method. Unset: \
                  approle or kubernetes.",
    example: "kubernetes-prod",
    accepted: "a mount path",
};

pub static BRUTOR_KEYRING_VAULT_PREVIOUS_KEYS: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_VAULT_PREVIOUS_KEYS",
    kind: Kind::List,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Transit keys (<mount>/keys/<name>) the vault-transit backend still unwraps \
                  under, besides its key, until a re-wrap to the new key is done. A rotation of \
                  the same Transit key needs no entry.",
    example: "transit/keys/brutor-keyring-2025",
    accepted: "comma-separated <mount>/keys/<name>",
};

pub static BRUTOR_KEYRING_PKCS11_MODULE: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_PKCS11_MODULE",
    kind: Kind::Path,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The PKCS#11 module (a shared library) of the pkcs11 backend's token: the HSM \
                  vendor's, or SoftHSM's.",
    example: "/usr/lib/softhsm/libsofthsm2.so",
    accepted: "a readable file",
};

pub static BRUTOR_KEYRING_PKCS11_KEY: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_PKCS11_KEY",
    kind: Kind::String,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The AES key on the token that wraps the keyring's roots, as a PKCS#11 URI \
                  with the token's label and the object's label or id. The key must be sensitive \
                  and not extractable. Set: the pkcs11 backend is configured.",
    example: "pkcs11:token=brutor;object=keyring",
    accepted: "pkcs11:token=<label>;object=<label>[;id=<hex>]",
};

pub static BRUTOR_KEYRING_PKCS11_PIN: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_PKCS11_PIN",
    kind: Kind::String,
    default: None,
    required: false,
    secret: true,
    edition: Edition::Both,
    description: "The token's user PIN. One of this or BRUTOR_KEYRING_PKCS11_PIN_FILE.",
    example: "<user PIN>",
    accepted: "the user PIN",
};

pub static BRUTOR_KEYRING_PKCS11_PIN_FILE: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_PKCS11_PIN_FILE",
    kind: Kind::Path,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "A file holding the token's user PIN.",
    example: "/run/secrets/pkcs11-pin",
    accepted: "a readable file",
};

pub static BRUTOR_KEYRING_PKCS11_PREVIOUS_KEYS: EnvVar = EnvVar {
    name: "BRUTOR_KEYRING_PKCS11_PREVIOUS_KEYS",
    kind: Kind::List,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "PKCS#11 URIs of keys on the same token the pkcs11 backend still unwraps under, \
                  besides its key, until a re-wrap to the new key is done.",
    example: "pkcs11:token=brutor;object=keyring-2025",
    accepted: "comma-separated PKCS#11 URIs",
};

// ── proxying ───────────────────────────────────────────────────────────────

pub static BRUTOR_MCP_TIMEOUT_SECS: EnvVar = EnvVar {
    name: "BRUTOR_MCP_TIMEOUT_SECS",
    kind: Kind::Integer,
    default: Some("30"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Seconds the gateway waits for an MCP server that has no timeout of its own \
                  configured.",
    example: "60",
    accepted: "a whole number of seconds, 1 or more",
};

pub static BRUTOR_A2A_DELEGATION_MAX_AGE_SECS: EnvVar = EnvVar {
    name: "BRUTOR_A2A_DELEGATION_MAX_AGE_SECS",
    kind: Kind::Integer,
    default: Some("600"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Advanced. How long, in seconds, a signed delegation chain is trusted after \
                  it is issued (plus 60 s for clock skew), on every route, and the oldest \
                  parent step an agent-to-agent delegation may name: an older chain is treated \
                  as a replay. An agent that works longer than this on a delegated task before \
                  it calls the gateway or delegates further is refused too, so raise it above \
                  the longest such task; raising it widens the replay window by as much. At \
                  most one day: a retired key version must never sign a header that is still \
                  accepted.",
    example: "900",
    accepted: "a whole number of seconds, 1 to 86400",
};

pub static BRUTOR_EMBEDDING_MODEL: EnvVar = EnvVar {
    name: "BRUTOR_EMBEDDING_MODEL",
    kind: Kind::String,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Name of the embedding model of a tenant that has not chosen one. An agent \
                  needs no grant of its own for the tenant's embedding model. In the \
                  Enterprise Edition it is also what the knowledge base and the response \
                  cache embed with, and must equal the KB Uploader's and the Control Plane's \
                  BRUTOR_EMBEDDING_MODEL. No default.",
    example: "text-embedding-3-small",
    accepted: "a model name in the tenants' catalogs",
};

pub static BRUTOR_JUDGE_MODEL: EnvVar = EnvVar {
    name: "BRUTOR_JUDGE_MODEL",
    kind: Kind::String,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Name of the model that judges semantic policies for a tenant that has not \
                  chosen one. Without either, a semantic policy has no judge and says so.",
    example: "gpt-4o-mini",
    accepted: "a model name in the tenants' catalogs",
};

// ── media store ────────────────────────────────────────────────────────────

pub static BRUTOR_MEDIA_STORAGE_BACKEND: EnvVar = EnvVar {
    name: "BRUTOR_MEDIA_STORAGE_BACKEND",
    kind: Kind::String,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Where uploaded and generated files are kept. filesystem: files under \
                  BRUTOR_MEDIA_FILESYSTEM_DIR, for ONE gateway instance; the gateway serves \
                  their signed download links itself at /v1/media/. s3: the bucket named by \
                  BRUTOR_MEDIA_BUCKET, for any number of instances (several instances are an \
                  Enterprise Edition deployment). memory: in the gateway's \
                  process, lost at restart (development and tests). Unset: filesystem when \
                  BRUTOR_MEDIA_FILESYSTEM_DIR is set, memory otherwise.",
    example: "s3",
    accepted: "filesystem, s3 or memory",
};

pub static BRUTOR_MEDIA_FILESYSTEM_DIR: EnvVar = EnvVar {
    name: "BRUTOR_MEDIA_FILESYSTEM_DIR",
    kind: Kind::Path,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Directory of the filesystem media store: a volume of its own, mounted into \
                  the gateway and backed up with the database. Setting it selects the \
                  filesystem store unless BRUTOR_MEDIA_STORAGE_BACKEND says otherwise. Each \
                  tenant's files are under a directory of their own; names are ids the \
                  gateway mints. The gateway creates the directory and refuses to start when \
                  it cannot write there. One gateway instance only: several instances (an Enterprise Edition \
                  deployment) need s3.",
    example: "/var/lib/brutor/media",
    accepted: "an absolute or relative directory path",
};

pub static BRUTOR_MEDIA_FILESYSTEM_MAX_BYTES: EnvVar = EnvVar {
    name: "BRUTOR_MEDIA_FILESYSTEM_MAX_BYTES",
    kind: Kind::Integer,
    default: Some("10737418240"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Size limit of the filesystem media store, in bytes: the total of the stored \
                  files. A write that would pass it is refused (HTTP 507, naming this \
                  variable); the media GC's deletes make room again. Each tenant's own media \
                  quota still applies within it. Default 10 GiB.",
    example: "53687091200",
    accepted: "a whole number of bytes, 1 or more",
};

pub static BRUTOR_MEDIA_BUCKET: EnvVar = EnvVar {
    name: "BRUTOR_MEDIA_BUCKET",
    kind: Kind::String,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Bucket of the media store. Required when BRUTOR_MEDIA_STORAGE_BACKEND is s3: \
                  the gateway refuses to start without it.",
    example: "brutor-media",
    accepted: "a bucket name",
};

pub static BRUTOR_MEDIA_S3_REGION: EnvVar = EnvVar {
    name: "BRUTOR_MEDIA_S3_REGION",
    kind: Kind::String,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Region of the media bucket. Unset: AWS_REGION, and us-east-1 when that is \
                  unset too.",
    example: "eu-north-1",
    accepted: "a region name",
};

pub static AWS_REGION: EnvVar = EnvVar {
    name: "AWS_REGION",
    kind: Kind::String,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The AWS SDK's region. The gateway itself reads it only as the region of the \
                  media bucket when BRUTOR_MEDIA_S3_REGION is unset.",
    example: "eu-north-1",
    accepted: "a region name",
};

pub static BRUTOR_MEDIA_S3_ENDPOINT: EnvVar = EnvVar {
    name: "BRUTOR_MEDIA_S3_ENDPOINT",
    kind: Kind::Url,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Endpoint of an S3-compatible store (MinIO, R2) as the gateway reaches it. \
                  Unset: AWS S3 in the region.",
    example: "http://minio:9000",
    accepted: "an http:// or https:// URL",
};

pub static BRUTOR_MEDIA_S3_PUBLIC_ENDPOINT: EnvVar = EnvVar {
    name: "BRUTOR_MEDIA_S3_PUBLIC_ENDPOINT",
    kind: Kind::Url,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Endpoint of the same store as a browser reaches it, used only in the signed \
                  download URLs the gateway hands out. Set it when that differs from \
                  BRUTOR_MEDIA_S3_ENDPOINT (a store on a container network). Unset: the \
                  endpoint the gateway uses.",
    example: "http://localhost:9000",
    accepted: "an http:// or https:// URL",
};

pub static BRUTOR_MEDIA_S3_FORCE_PATH_STYLE_ENABLED: EnvVar = EnvVar {
    name: "BRUTOR_MEDIA_S3_FORCE_PATH_STYLE_ENABLED",
    kind: Kind::Boolean,
    default: Some("true"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Addresses the bucket as a path (endpoint/bucket), which MinIO and most \
                  S3-compatible stores need. Set false for AWS S3.",
    example: "false",
    accepted: "true, false, 1, 0, yes, no, on, off",
};

pub static BRUTOR_MEDIA_S3_ACCESS_KEY_ID: EnvVar = EnvVar {
    name: "BRUTOR_MEDIA_S3_ACCESS_KEY_ID",
    kind: Kind::String,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Access key of the media store. Set it together with \
                  BRUTOR_MEDIA_S3_SECRET_ACCESS_KEY, or set neither and the AWS SDK's own \
                  credential chain is used (an instance or task role).",
    example: "brutor-media",
    accepted: "an access key id",
};

pub static BRUTOR_MEDIA_S3_SECRET_ACCESS_KEY: EnvVar = EnvVar {
    name: "BRUTOR_MEDIA_S3_SECRET_ACCESS_KEY",
    kind: Kind::String,
    default: None,
    required: false,
    secret: true,
    edition: Edition::Both,
    description: "Secret key of the media store. See BRUTOR_MEDIA_S3_ACCESS_KEY_ID.",
    example: "<the secret key of the media store>",
    accepted: "a secret access key",
};

pub static BRUTOR_MEDIA_SIGNED_URL_TTL_SECS: EnvVar = EnvVar {
    name: "BRUTOR_MEDIA_SIGNED_URL_TTL_SECS",
    kind: Kind::Integer,
    default: Some("900"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Lifetime, in seconds, of a signed download URL. Never less than 60, at most \
                  one day (the keyring keeps a retired key version verifying that long).",
    example: "300",
    accepted: "a whole number of seconds, 1 to 86400; below 60 is 60",
};

// ── skill runner ───────────────────────────────────────────────────────────

pub static BRUTOR_SKILL_RUNNER_URL: EnvVar = EnvVar {
    name: "BRUTOR_SKILL_RUNNER_URL",
    kind: Kind::Url,
    default: Some("http://skill-runner:8210"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Base URL of the Skill Runner, which runs skill scripts for the gateway. It \
                  must point at the runner's BRUTOR_SKILL_RUNNER_LISTEN_ADDR.",
    example: "http://localhost:8210",
    accepted: "an http:// or https:// URL",
};

pub static BRUTOR_SKILL_RUNNER_JWT_SECRET: EnvVar = EnvVar {
    name: "BRUTOR_SKILL_RUNNER_JWT_SECRET",
    kind: Kind::String,
    default: None,
    required: false,
    secret: true,
    edition: Edition::Both,
    description: "Secret the gateway signs each execution token for the Skill Runner with. Must \
                  equal the runner's BRUTOR_SKILL_RUNNER_JWT_SECRET. Unset: the gateway starts, \
                  and every skill execution fails with a message that names this variable.",
    example: "<output of: openssl rand -hex 32>",
    accepted: "at least 32 characters (the runner refuses a shorter one)",
};

pub static BRUTOR_SKILL_RUNNER_SANDBOX_TIMEOUT_SECS: EnvVar = EnvVar {
    name: "BRUTOR_SKILL_RUNNER_SANDBOX_TIMEOUT_SECS",
    kind: Kind::Integer,
    default: Some("30"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Advanced. Wall-clock limit, in seconds, of a skill script in SANDBOX mode. The \
                  Skill Runner enforces it; the gateway reads the same variable to wait for a \
                  run that long plus a margin. Set the same value on both.",
    example: "60",
    accepted: "a whole number of seconds, 1 or more",
};

pub static BRUTOR_SKILL_RUNNER_TRUSTED_TIMEOUT_SECS: EnvVar = EnvVar {
    name: "BRUTOR_SKILL_RUNNER_TRUSTED_TIMEOUT_SECS",
    kind: Kind::Integer,
    default: Some("120"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Advanced. Wall-clock limit, in seconds, of a skill script in TRUSTED mode. The \
                  Skill Runner enforces it; the gateway reads the same variable to wait for a \
                  run that long plus a margin. Set the same value on both.",
    example: "300",
    accepted: "a whole number of seconds, 1 or more",
};

// ── outbound policy and autonomy ───────────────────────────────────────────

pub static BRUTOR_OUTBOUND_ALLOW_HOSTS: EnvVar = EnvVar {
    name: "BRUTOR_OUTBOUND_ALLOW_HOSTS",
    kind: Kind::List,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Outbound policy. Destinations of MCP servers, model endpoints, agents, IdPs, \
                  webhooks and witnesses at a private address (loopback, RFC 1918, carrier-grade \
                  NAT, IPv6 unique-local, and a name that resolves to one) are refused unless \
                  listed here; link-local and cloud metadata addresses are refused whatever this \
                  says. A host name allows every address it resolves to, *.domain the domain and \
                  its subdomains, an address or CIDR range those addresses. The Control Plane and \
                  KB Connector Sync read the same variable.",
    example: "mcp.internal,*.corp.example,10.20.0.0/16,ollama",
    accepted: "comma-separated host names, *.domain, IP addresses and CIDR ranges (no port, \
               scheme or path)",
};

pub static BRUTOR_OUTBOUND_LIST_LIMITS: EnvVar = EnvVar {
    name: "BRUTOR_OUTBOUND_LIST_LIMITS",
    kind: Kind::List,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Outbound policy. The outer limits of Allowed addresses in the Admin Console: an \
                  entry there holds only inside one of these. An address or network inside a \
                  network named here, a host name or *.domain inside a name named here. Unset: no \
                  outer limit. It does not limit BRUTOR_OUTBOUND_ALLOW_HOSTS. Set the same value on \
                  the Control Plane, the Core Gateway, KB Connector Sync and the MCP Registry: each \
                  applies it itself.",
    example: "10.20.0.0/16,*.corp.example",
    accepted: "comma-separated host names, *.domain, IP addresses and CIDR ranges (no port, \
               scheme or path)",
};

pub static BRUTOR_OUTBOUND_OWN_SERVICES: EnvVar = EnvVar {
    name: "BRUTOR_OUTBOUND_OWN_SERVICES",
    kind: Kind::List,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Outbound policy. The installation's own services (database, Redis, object store, \
                  Qdrant, internal services) and networks, which no entry of Allowed addresses in \
                  the Admin Console ever opens. Each service knows the ones its own settings name; \
                  list here the others: those that only another service connects to, replicas, and \
                  the node and pod networks of a cluster. The download packages and the chart fill \
                  it in. Set the same value on the Control Plane, the Core Gateway, KB Connector \
                  Sync and the MCP Registry.",
    example: "postgres,redis,minio,10.244.0.0/16",
    accepted: "comma-separated host names, *.domain, IP addresses and CIDR ranges (no port, \
               scheme or path)",
};

pub static BRUTOR_OUTBOUND_PROXY: EnvVar = EnvVar {
    name: "BRUTOR_OUTBOUND_PROXY",
    kind: Kind::String,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Egress proxy for administrator destinations (MCP servers, model providers, \
                  agents, IdPs, webhooks, witnesses, fetched URLs). An https destination goes \
                  through it with CONNECT; TLS runs end to end to the destination and is verified \
                  against the system's roots and BRUTOR_EXTRA_CA_FILE's; the outbound policy \
                  judges the destination (every address its name resolves to) before the egress proxy is \
                  asked for it, and every redirect hop again. An http destination and a host \
                  BRUTOR_OUTBOUND_NO_PROXY lists are connected directly, under the policy. An \
                  https:// proxy is reached over TLS, verified the same way. The installation's \
                  own services never go through it. Unset: every destination is connected \
                  directly. The Control Plane, KB Connector Sync and MCP Registry read the same \
                  variable.",
    example: "http://proxy.corp.example:3128",
    accepted: "an http:// or https:// URL with a host and optional port; no credentials, path \
               or query",
};

pub static BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE: EnvVar = EnvVar {
    name: "BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE",
    kind: Kind::Path,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "File whose first line is the egress proxy's username:password, sent as Basic \
                  Proxy-Authorization on each CONNECT; never logged. Set only with \
                  BRUTOR_OUTBOUND_PROXY. Unset: the egress proxy is asked without credentials. The \
                  start is refused when the file cannot be read or is not of that form.",
    example: "/run/secrets/brutor-proxy-credentials",
    accepted: "a path to a readable file whose first line is username:password",
};

pub static BRUTOR_OUTBOUND_NO_PROXY: EnvVar = EnvVar {
    name: "BRUTOR_OUTBOUND_NO_PROXY",
    kind: Kind::List,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Administrator destinations connected directly although BRUTOR_OUTBOUND_PROXY \
                  is set (a model server on the private network, a cloud provider's private \
                  endpoint), still under the outbound policy. Matched against the URL's host as \
                  written: a host name exactly, *.domain the domain and its subdomains, an IP \
                  address or CIDR range an address literal. Set only with BRUTOR_OUTBOUND_PROXY.",
    example: "models.corp.example,*.svc.cluster.local,10.20.0.0/16",
    accepted: "comma-separated host names, *.domain, IP addresses and CIDR ranges (no port, \
               scheme or path)",
};

pub static HTTP_PROXY: EnvVar = EnvVar {
    name: "HTTP_PROXY",
    kind: Kind::String,
    default: None,
    required: false,
    // A proxy URL may carry credentials: never printed.
    secret: true,
    edition: Edition::Both,
    description: "Not used: the gateway routes nothing through the environment's proxy variables. Administrator destinations go through BRUTOR_OUTBOUND_PROXY alone. The start is refused when this is set and does not name the same proxy (scheme, host and port) as BRUTOR_OUTBOUND_PROXY.",
    example: "<http://proxy.corp.example:3128>",
    accepted: "unset, or the egress proxy BRUTOR_OUTBOUND_PROXY names",
};

pub static HTTPS_PROXY: EnvVar = EnvVar {
    name: "HTTPS_PROXY",
    kind: Kind::String,
    default: None,
    required: false,
    // A proxy URL may carry credentials: never printed.
    secret: true,
    edition: Edition::Both,
    description: "Not used: the gateway routes nothing through the environment's proxy variables. Administrator destinations go through BRUTOR_OUTBOUND_PROXY alone. The start is refused when this is set and does not name the same proxy (scheme, host and port) as BRUTOR_OUTBOUND_PROXY.",
    example: "<http://proxy.corp.example:3128>",
    accepted: "unset, or the egress proxy BRUTOR_OUTBOUND_PROXY names",
};

pub static ALL_PROXY: EnvVar = EnvVar {
    name: "ALL_PROXY",
    kind: Kind::String,
    default: None,
    required: false,
    // A proxy URL may carry credentials: never printed.
    secret: true,
    edition: Edition::Both,
    description: "Not used: the gateway routes nothing through the environment's proxy variables. Administrator destinations go through BRUTOR_OUTBOUND_PROXY alone. The start is refused when this is set and does not name the same proxy (scheme, host and port) as BRUTOR_OUTBOUND_PROXY.",
    example: "<http://proxy.corp.example:3128>",
    accepted: "unset, or the egress proxy BRUTOR_OUTBOUND_PROXY names",
};

pub static NO_PROXY: EnvVar = EnvVar {
    name: "NO_PROXY",
    kind: Kind::String,
    default: None,
    required: false,
    // A proxy URL may carry credentials: never printed.
    secret: true,
    edition: Edition::Both,
    description: "Not used: the gateway reads BRUTOR_OUTBOUND_NO_PROXY instead. The start is refused when this is set and does not list the same entries as BRUTOR_OUTBOUND_NO_PROXY (a leading dot read as *.).",
    example: "<*.corp.example,10.0.0.0/8>",
    accepted: "unset, or the entries of BRUTOR_OUTBOUND_NO_PROXY",
};

pub static HTTP_PROXY_LOWER: EnvVar = EnvVar {
    name: "http_proxy",
    kind: Kind::String,
    default: None,
    required: false,
    // A proxy URL may carry credentials: never printed.
    secret: true,
    edition: Edition::Both,
    description: "Not used: the gateway routes nothing through the environment's proxy variables. Administrator destinations go through BRUTOR_OUTBOUND_PROXY alone. The start is refused when this is set and does not name the same proxy (scheme, host and port) as BRUTOR_OUTBOUND_PROXY.",
    example: "<http://proxy.corp.example:3128>",
    accepted: "unset, or the egress proxy BRUTOR_OUTBOUND_PROXY names",
};

pub static HTTPS_PROXY_LOWER: EnvVar = EnvVar {
    name: "https_proxy",
    kind: Kind::String,
    default: None,
    required: false,
    // A proxy URL may carry credentials: never printed.
    secret: true,
    edition: Edition::Both,
    description: "Not used: the gateway routes nothing through the environment's proxy variables. Administrator destinations go through BRUTOR_OUTBOUND_PROXY alone. The start is refused when this is set and does not name the same proxy (scheme, host and port) as BRUTOR_OUTBOUND_PROXY.",
    example: "<http://proxy.corp.example:3128>",
    accepted: "unset, or the egress proxy BRUTOR_OUTBOUND_PROXY names",
};

pub static ALL_PROXY_LOWER: EnvVar = EnvVar {
    name: "all_proxy",
    kind: Kind::String,
    default: None,
    required: false,
    // A proxy URL may carry credentials: never printed.
    secret: true,
    edition: Edition::Both,
    description: "Not used: the gateway routes nothing through the environment's proxy variables. Administrator destinations go through BRUTOR_OUTBOUND_PROXY alone. The start is refused when this is set and does not name the same proxy (scheme, host and port) as BRUTOR_OUTBOUND_PROXY.",
    example: "<http://proxy.corp.example:3128>",
    accepted: "unset, or the egress proxy BRUTOR_OUTBOUND_PROXY names",
};

pub static NO_PROXY_LOWER: EnvVar = EnvVar {
    name: "no_proxy",
    kind: Kind::String,
    default: None,
    required: false,
    // A proxy URL may carry credentials: never printed.
    secret: true,
    edition: Edition::Both,
    description: "Not used: the gateway reads BRUTOR_OUTBOUND_NO_PROXY instead. The start is refused when this is set and does not list the same entries as BRUTOR_OUTBOUND_NO_PROXY (a leading dot read as *.).",
    example: "<*.corp.example,10.0.0.0/8>",
    accepted: "unset, or the entries of BRUTOR_OUTBOUND_NO_PROXY",
};

pub static BRUTOR_A2A_DEMO_HANDLERS_ENABLED: EnvVar = EnvVar {
    name: "BRUTOR_A2A_DEMO_HANDLERS_ENABLED",
    kind: Kind::Boolean,
    default: Some("false"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Runs the built-in demonstration handlers of inbound A2A agents (the sample \
                  agent card's multi-turn dialog, handler type multi_turn_demo). Off: a message \
                  to a capability bound to one is refused with UnsupportedOperationError, like \
                  any capability no handler runs. For a trial or demonstration installation \
                  only, never for production traffic.",
    example: "true",
    accepted: "true, false, 1, 0, yes, no, on, off",
};

pub static BRUTOR_AUTONOMY_FALLBACK_FLOOR: EnvVar = EnvVar {
    name: "BRUTOR_AUTONOMY_FALLBACK_FLOOR",
    kind: Kind::String,
    default: Some("restricted"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Autonomy level an agent runs at while the governance database cannot be read \
                  and the gateway has no recent level for it. restricted keeps reads and chat \
                  serving and holds everything that changes the world; suspended stops the \
                  agent.",
    example: "suspended",
    accepted: "autonomous, approval_required, restricted or suspended",
};

// ── audit chain and evidence ───────────────────────────────────────────────

pub static BRUTOR_AUDIT_SIGNING_KEY: EnvVar = EnvVar {
    name: "BRUTOR_AUDIT_SIGNING_KEY",
    kind: Kind::String,
    default: None,
    required: false,
    secret: true,
    edition: Edition::Both,
    description: "Ed25519 seed the gateway signs audit-chain checkpoints, manifests and prune \
                  records with. The packages generate it at first start. Unset, and \
                  BRUTOR_AUDIT_SIGNING_KEY_REF unset: the rows are still hash-chained, nothing \
                  is signed, and /health reports the chain as unsigned (critical).",
    example: "<output of: openssl rand -hex 32>",
    accepted: "exactly 64 hexadecimal characters (32 bytes)",
};

pub static BRUTOR_AUDIT_SIGNING_KEY_REF: EnvVar = EnvVar {
    name: "BRUTOR_AUDIT_SIGNING_KEY_REF",
    kind: Kind::String,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "A signing key held by the keyring's key backend (BRUTOR_KEYRING_BACKEND), in \
                  the backend's spelling: an AWS KMS key ARN or id, a Cloud KMS key version, a \
                  Key Vault key URL, a Vault Transit key (<mount>/keys/<name>), a PKCS#11 URI. \
                  The audit chain is then signed inside the KMS or HSM (Ed25519, or ECDSA \
                  P-256 over SHA-256), and the private key never reaches the gateway. Checked \
                  at start: the gateway does not start when the key does not sign. Not \
                  together with BRUTOR_AUDIT_SIGNING_KEY.",
    example: "arn:aws:kms:eu-west-1:111122223333:key/0b6a1f3e-1d2c-4e5f-8a9b-0c1d2e3f4a5b",
    accepted: "a key reference of the active key backend",
};

pub static BRUTOR_REQUIRE_SIGNED_EVIDENCE_ENABLED: EnvVar = EnvVar {
    name: "BRUTOR_REQUIRE_SIGNED_EVIDENCE_ENABLED",
    kind: Kind::Boolean,
    default: Some("false"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The gateway does not start unless the audit chain and the evidence are signed: \
                  BRUTOR_AUDIT_SIGNING_KEY or BRUTOR_AUDIT_SIGNING_KEY_REF, and \
                  BRUTOR_EVIDENCE_SIGNING_KEY or BRUTOR_EVIDENCE_SIGNING_KEY_REF. The packages \
                  (Docker Compose, Helm) set it. Off: a key that is missing leaves its records \
                  unsigned, and /health lists that as a critical.",
    example: "true",
    accepted: "true, false, 1, 0, yes, no, on, off",
};

pub static BRUTOR_AUDIT_TRUSTED_KEYS: EnvVar = EnvVar {
    name: "BRUTOR_AUDIT_TRUSTED_KEYS",
    kind: Kind::List,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Public keys, besides the gateway's own, whose audit-chain checkpoints verify: \
                  the keys of earlier instances and, in an Enterprise Edition deployment of \
                  several, of the other instances.",
    example: "3f9a0c1e5b7d2f4a6c8e0b1d3f5a7c9e1b3d5f7a9c0e2b4d6f8a1c3e5b7d9f0a",
    accepted: "comma-separated public keys in hex: Ed25519 (64 characters, or its \
               SubjectPublicKeyInfo) or the SubjectPublicKeyInfo of a P-256 key",
};

pub static BRUTOR_AUDIT_LOSS_POLICY: EnvVar = EnvVar {
    name: "BRUTOR_AUDIT_LOSS_POLICY",
    kind: Kind::String,
    default: Some("fail_closed"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "What the gateway does when it cannot keep the audit record of a governed \
                  call. fail_closed: a call is admitted only when the audit writer has room \
                  for its record, and refused with 503 and Retry-After, before anything is \
                  sent upstream, when it has none or can persist nothing; no record is \
                  discarded. shed: calls are never refused for this; a record the writer \
                  cannot keep is discarded, counted (brutor_audit_rows_lost_total) and raised \
                  as a critical Inbox item. shed is logged at every start.",
    example: "fail_closed",
    accepted: "fail_closed or shed",
};

pub static BRUTOR_AUDIT_WAL_DIR: EnvVar = EnvVar {
    name: "BRUTOR_AUDIT_WAL_DIR",
    kind: Kind::Path,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Directory of the audit spill: an append-only, checksummed file the audit \
                  writer appends to (and flushes to disk) when neither Postgres nor the Redis \
                  spool takes its records, replayed into Postgres once it does. A volume of \
                  its own that survives a restart. Each process writes a directory of its own, \
                  and adopts and replays one a process that stopped left behind; in an \
                  Enterprise Edition deployment of several instances they may share one \
                  volume. The volume must support advisory file locks. The \
                  gateway refuses to start when it cannot create and lock its directory \
                  there. Required under BRUTOR_AUDIT_LOSS_POLICY=fail_closed (the default): \
                  every admitted governed call's intent (who called, with what, on which \
                  route) is written here and flushed to disk, in group commits, before the \
                  call is sent, and a call whose intent cannot be written is refused; after a \
                  crash the next process records each call that was in flight as \
                  interrupted. Unset under shed: no intents and no spill.",
    example: "/app/audit-wal",
    accepted: "an absolute or relative directory path",
};

pub static BRUTOR_AUDIT_WAL_MAX_BYTES: EnvVar = EnvVar {
    name: "BRUTOR_AUDIT_WAL_MAX_BYTES",
    kind: Kind::Integer,
    default: Some("1073741824"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Size limit of this instance's audit spill, in bytes. When a record would pass \
                  it, or the volume is out of space, the spill takes nothing more and \
                  BRUTOR_AUDIT_LOSS_POLICY decides: fail_closed refuses governed calls while \
                  no store takes records; shed discards and reports them. Default 1 GiB.",
    example: "4294967296",
    accepted: "a whole number of bytes, 1 or more",
};

pub static BRUTOR_AUDIT_ADMISSION_WAIT_MS: EnvVar = EnvVar {
    name: "BRUTOR_AUDIT_ADMISSION_WAIT_MS",
    kind: Kind::Integer,
    default: Some("1000"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "How long a governed call waits for room in the audit writer before it is \
                  refused with 503 and Retry-After (fail_closed only). The writer has room \
                  for as many records as are not yet persisted; this bounds the wait when it \
                  is full.",
    example: "2000",
    accepted: "a whole number of milliseconds, 1 or more",
};

pub static BRUTOR_SPOOL_MAX_ITEMS: EnvVar = EnvVar {
    name: "BRUTOR_SPOOL_MAX_ITEMS",
    kind: Kind::Integer,
    default: Some("1000000"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The most items each Redis spool list holds (usage rows waiting for the \
                  database, refused usage rows, audit rows and batches). A full list refuses \
                  more, and nothing is evicted: usage rows are then held and governed calls \
                  refused with 503 usage_unavailable; audit rows go to the local spill.",
    example: "2000000",
    accepted: "a whole number of items, 1 or more",
};

pub static BRUTOR_USAGE_DEAD_LETTER_TTL_SECS: EnvVar = EnvVar {
    name: "BRUTOR_USAGE_DEAD_LETTER_TTL_SECS",
    kind: Kind::Integer,
    default: Some("86400"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "How long a usage row the database refused is retried (with a growing \
                  interval) before it is recorded in usage_log_dead_letters and raised in \
                  the tenant's Inbox.",
    example: "172800",
    accepted: "a whole number of seconds, 1 or more",
};

pub static BRUTOR_EVIDENCE_SIGNING_KEY: EnvVar = EnvVar {
    name: "BRUTOR_EVIDENCE_SIGNING_KEY",
    kind: Kind::String,
    default: None,
    required: false,
    secret: true,
    edition: Edition::Both,
    description: "Ed25519 seed of the deployment's evidence key: every governed decision is \
                  sealed as a signed statement with it. Unset, and \
                  BRUTOR_EVIDENCE_SIGNING_KEY_REF unset: no record is sealed, traffic is \
                  unaffected, and the console says so. When replacing it, add its public key \
                  and the instant it stopped signing to BRUTOR_EVIDENCE_RETIRED_KEYS.",
    example: "<output of: openssl rand -hex 32>",
    accepted: "exactly 64 hexadecimal characters (32 bytes)",
};

pub static BRUTOR_EVIDENCE_SIGNING_KEY_REF: EnvVar = EnvVar {
    name: "BRUTOR_EVIDENCE_SIGNING_KEY_REF",
    kind: Kind::String,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The deployment's evidence key held by the keyring's key backend \
                  (BRUTOR_KEYRING_BACKEND), in the backend's spelling: an AWS KMS key ARN or id, \
                  a Cloud KMS key version, a Key Vault key URL, a Vault Transit key \
                  (<mount>/keys/<name>), a PKCS#11 URI. Action records and tree heads are then \
                  signed inside the KMS or HSM, as EdDSA (an Ed25519 key) or ES256 (a P-256 \
                  key), and the private key never reaches the gateway. Checked at start: the \
                  gateway does not start when the key does not sign. Not together with \
                  BRUTOR_EVIDENCE_SIGNING_KEY. When replacing it, add its public key and the \
                  instant it stopped signing to BRUTOR_EVIDENCE_RETIRED_KEYS.",
    example: "arn:aws:kms:eu-west-1:111122223333:key/7c2e9a14-3b5d-4f60-9e8a-1d2c3b4a5f60",
    accepted: "a key reference of the active key backend",
};

pub static BRUTOR_EVIDENCE_TENANT_KEY_CUSTODY: EnvVar = EnvVar {
    name: "BRUTOR_EVIDENCE_TENANT_KEY_CUSTODY",
    kind: Kind::String,
    default: Some("sealed"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Where a tenant's own evidence key is made when a rotation names no key. \
                  sealed: an Ed25519 (or P-256) seed sealed with the installation keyring. \
                  backend: a key the gateway creates for the tenant on the keyring's key backend \
                  (BRUTOR_KEYRING_BACKEND: AWS KMS, Cloud KMS, Key Vault, Vault Transit, \
                  PKCS#11), ES256 unless the rotation asks for EdDSA; its private half never \
                  reaches the gateway, and a retired one is disabled on the backend. Checked at \
                  start: backend needs a key backend that creates signing keys. A rotation may \
                  name an existing backend key instead, whatever this says.",
    example: "backend",
    accepted: "sealed, backend",
};

pub static BRUTOR_EVIDENCE_RETIRED_KEYS: EnvVar = EnvVar {
    name: "BRUTOR_EVIDENCE_RETIRED_KEYS",
    kind: Kind::List,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Earlier deployment evidence keys, each with the instant it stopped signing. \
                  Still published (with that instant as valid_until) and trusted for what they \
                  signed before it; a signature dated at or after it is refused, and nothing \
                  is signed with them.",
    example: "3f9a0c1e5b7d2f4a6c8e0b1d3f5a7c9e1b3d5f7a9c0e2b4d6f8a1c3e5b7d9f0a@2026-11-20T09:00:00Z",
    accepted: "comma-separated KEY@RETIRED_AT: the public key in hex, Ed25519 (64 characters) or \
               the DER SubjectPublicKeyInfo of a P-256 key (182 characters), and the RFC 3339 \
               instant it stopped signing",
};

pub static BRUTOR_DEPLOYMENT_ID: EnvVar = EnvVar {
    name: "BRUTOR_DEPLOYMENT_ID",
    kind: Kind::String,
    default: Some("default"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Stable identity of this deployment. It is hashed into the identifier of every \
                  tenant's evidence log: set it once and never change it, a new value starts \
                  new logs.",
    example: "acme-prod",
    accepted: "any text",
};

pub static BRUTOR_EVIDENCE_ISSUER: EnvVar = EnvVar {
    name: "BRUTOR_EVIDENCE_ISSUER",
    kind: Kind::String,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Issuer written into every signed statement. Unset: \
                  urn:brutor:deployment:<BRUTOR_DEPLOYMENT_ID>. A deployment that publishes a \
                  did:web sets it here.",
    example: "did:web:gateway.example.com",
    accepted: "a URI",
};

pub static BRUTOR_EVIDENCE_HEAD_CADENCE_ENTRIES: EnvVar = EnvVar {
    name: "BRUTOR_EVIDENCE_HEAD_CADENCE_ENTRIES",
    kind: Kind::Integer,
    default: Some("100"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "A signed tree head is issued for a tenant's evidence log once this many \
                  entries are not yet covered by one.",
    example: "500",
    accepted: "a whole number, 1 or more",
};

pub static BRUTOR_EVIDENCE_HEAD_CADENCE_SECS: EnvVar = EnvVar {
    name: "BRUTOR_EVIDENCE_HEAD_CADENCE_SECS",
    kind: Kind::Integer,
    default: Some("900"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "A signed tree head is issued once the oldest entry not yet covered by one is \
                  this many seconds old. Checked when an entry is appended: an idle log issues \
                  none.",
    example: "300",
    accepted: "a whole number of seconds, 1 or more",
};

pub static BRUTOR_EVIDENCE_WITNESS_ENABLED: EnvVar = EnvVar {
    name: "BRUTOR_EVIDENCE_WITNESS_ENABLED",
    kind: Kind::Boolean,
    default: Some("true"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Registers signed tree heads with the tenants' witnesses. An incident kill \
                  switch: false stops every call to a witness and traffic is unaffected; each \
                  head issued meanwhile is recorded as unwitnessed (a receipt row with verdict \
                  skipped per witness, naming this variable, and a warning in the log), so a \
                  verifier sees standalone heads for that period. Back to true, the retry loop \
                  submits those heads (up to 30 days old).",
    example: "false",
    accepted: "true, false, 1, 0, yes, no, on, off",
};

pub static BRUTOR_EVIDENCE_PROFILE_AAC_ENABLED: EnvVar = EnvVar {
    name: "BRUTOR_EVIDENCE_PROFILE_AAC_ENABLED",
    kind: Kind::Boolean,
    default: Some("false"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Experimental. Serves the Agent Action Capsule export of evidence records, \
                  which follows an individual Internet-Draft: its format, its route and this \
                  setting may change or be removed in any release, and a capsule is not \
                  covered by the evidence compatibility promise (records and bundles are). \
                  Off: that route answers 404.",
    example: "true",
    accepted: "true, false, 1, 0, yes, no, on, off",
};

// ── Microsoft Entra ID (Azure OpenAI and Azure AI Foundry models) ─────────────

pub static BRUTOR_AZURE_AMBIENT_IDENTITY_TENANTS: EnvVar = EnvVar {
    name: "BRUTOR_AZURE_AMBIENT_IDENTITY_TENANTS",
    kind: Kind::List,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The tenants whose Azure models may sign in to Microsoft Entra ID as the \
                  gateway's own Azure identity (azure_auth_method managed_identity or \
                  workload_identity). An entry is a tenant id, for any identity of the gateway, \
                  or <tenant id>:<client id>, for that identity only. Unset: no tenant may; a \
                  model that tries is refused. A model's own application (client secret or \
                  certificate) needs no entry.",
    example: "default",
    accepted: "comma-separated tenant ids, each optionally :<client id>",
};

pub static AZURE_FEDERATED_TOKEN_FILE: EnvVar = EnvVar {
    name: "AZURE_FEDERATED_TOKEN_FILE",
    kind: Kind::Path,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The token Kubernetes projects into the gateway's pod for Microsoft Entra \
                  workload identity federation (set by the AKS workload identity webhook). It \
                  is read again at every sign-in. Unset: an Azure model with \
                  azure_auth_method workload_identity is refused.",
    example: "/var/run/secrets/azure/tokens/azure-identity-token",
    accepted: "a file path",
};

pub static AZURE_CLIENT_ID: EnvVar = EnvVar {
    name: "AZURE_CLIENT_ID",
    kind: Kind::String,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The Entra application a workload-identity model signs in as when the model \
                  names none (set by the AKS workload identity webhook).",
    example: "00000000-0000-0000-0000-000000000000",
    accepted: "an application (client) id",
};

pub static AZURE_TENANT_ID: EnvVar = EnvVar {
    name: "AZURE_TENANT_ID",
    kind: Kind::String,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The Entra tenant of a workload-identity model that names none (set by the \
                  AKS workload identity webhook).",
    example: "00000000-0000-0000-0000-000000000000",
    accepted: "a tenant id or domain",
};

pub static AZURE_AUTHORITY_HOST: EnvVar = EnvVar {
    name: "AZURE_AUTHORITY_HOST",
    kind: Kind::String,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The Entra authority of a workload-identity model that names none (set by the \
                  AKS workload identity webhook). Only login.microsoftonline.com, \
                  login.microsoftonline.us and login.partner.microsoftonline.cn are used.",
    example: "https://login.microsoftonline.com/",
    accepted: "an Entra authority host or URL",
};

pub static IDENTITY_ENDPOINT: EnvVar = EnvVar {
    name: "IDENTITY_ENDPOINT",
    kind: Kind::Url,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The managed identity endpoint of Azure App Service and Azure Container Apps \
                  (set by the platform). With IDENTITY_HEADER, a managed-identity model and the \
                  azure-key-vault keyring backend sign in there; without, at the instance \
                  metadata service.",
    example: "http://localhost:42356/msi/token",
    accepted: "an http:// or https:// URL",
};

pub static IDENTITY_HEADER: EnvVar = EnvVar {
    name: "IDENTITY_HEADER",
    kind: Kind::String,
    default: None,
    required: false,
    secret: true,
    edition: Edition::Both,
    description: "The value the managed identity endpoint of IDENTITY_ENDPOINT requires in \
                  X-IDENTITY-HEADER (set by the platform).",
    example: "<set by the platform>",
    accepted: "text",
};

// ── telemetry ──────────────────────────────────────────────────────────────

pub static OTEL_EXPORTER_OTLP_ENDPOINT: EnvVar = EnvVar {
    name: "OTEL_EXPORTER_OTLP_ENDPOINT",
    kind: Kind::String,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "OTLP endpoint (gRPC) traces are exported to. Unset: no trace is exported. An \
                  https endpoint is exported to over TLS, its certificate verified against the \
                  system's roots and BRUTOR_EXTRA_CA_FILE's; an http endpoint is plain gRPC. The \
                  OpenTelemetry SDK reads its other OTEL_* variables itself.",
    example: "https://otel-collector:4317",
    accepted: "an OTLP endpoint URL (https for TLS, http for plain gRPC)",
};

pub static OTEL_SERVICE_NAME: EnvVar = EnvVar {
    name: "OTEL_SERVICE_NAME",
    kind: Kind::String,
    default: Some("brutor-gateway-core"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "service.name of the exported traces.",
    example: "brutor-gateway-core-eu",
    accepted: "a service name",
};

pub static BRUTOR_LOG_JSON_ENABLED: EnvVar = EnvVar {
    name: "BRUTOR_LOG_JSON_ENABLED",
    kind: Kind::Boolean,
    default: Some("false"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Writes the log as JSON lines, one object per event, for a log collector. \
                  Off: human-readable lines. RUST_LOG still chooses what is logged.",
    example: "true",
    accepted: "true, false, 1, 0, yes, no, on, off",
};

pub static RUST_LOG: EnvVar = EnvVar {
    name: "RUST_LOG",
    kind: Kind::String,
    default: Some("brutor_gateway_core=info,tower_http=info"),
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Log filter. The gateway does not start with a filter that does not parse.",
    example: "brutor_gateway_core=debug,tower_http=info",
    accepted: "tracing filter directives (target=level, comma-separated)",
};

// ── network classification (detection only) ──────────────────────────────

pub static BRUTOR_CLOUD_IP_RANGES_DIR: EnvVar = EnvVar {
    name: "BRUTOR_CLOUD_IP_RANGES_DIR",
    kind: Kind::Path,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Directory of the cloud providers' published IP range files and their \
                  PROVENANCE.json, as the gateway's --fetch-cloud-ip-ranges writes them: \
                  labels client addresses inside them as cloud (aws:<region>, gcp:<scope>, \
                  azure:<region>) for the network findings, reloaded within ten minutes of a \
                  change; a platform alert is raised when a file is older than 30 days. Never \
                  used for enforcement. Unset: no address is classed cloud.",
    example: "/etc/brutor/cloud-ip-ranges",
    accepted: "a directory path",
};

pub static BRUTOR_IP_INTEL_MMDB_PATH: EnvVar = EnvVar {
    name: "BRUTOR_IP_INTEL_MMDB_PATH",
    kind: Kind::List,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "Up to two IP intelligence databases in the MaxMind DB format (MaxMind \
                  GeoLite2 or GeoIP2 ASN and Country, or one IPinfo file), obtained by the \
                  operator under the provider's licence; Brutor ships none. Labels addresses \
                  of class other with their ASN and country (as<asn>:<CC>) for the network \
                  findings, reloaded within ten minutes of a change. Never used for \
                  enforcement. Unset: no ASN or country labels.",
    example: "/etc/brutor/GeoLite2-ASN.mmdb,/etc/brutor/GeoLite2-Country.mmdb",
    accepted: "one or two file paths, comma-separated",
};

// ── partner findings over mTLS ─────────────────────────────────────────────

pub static BRUTOR_CONTROL_PLANE_INTERNAL_URL: EnvVar = EnvVar {
    name: "BRUTOR_CONTROL_PLANE_INTERNAL_URL",
    kind: Kind::Url,
    default: None,
    required: false,
    secret: false,
    edition: Edition::Both,
    description: "The Control Plane's internal base URL, to which the mTLS listener forwards \
                  the findings of partners authenticated by their client certificate \
                  (POST /v1/integrations/findings on BRUTOR_GATEWAY_MTLS_LISTEN_ADDR), with \
                  BRUTOR_GATEWAY_SERVICE_API_KEY. Unset: those findings are answered 503 \
                  integration_mtls_unavailable; partners that post to the Control Plane \
                  with a workload-identity token or a shared secret are not affected.",
    example: "http://control-plane:5050",
    accepted: "an http:// or https:// URL with a host and no user, query or fragment",
};

pub static BRUTOR_GATEWAY_SERVICE_API_KEY: EnvVar = EnvVar {
    name: "BRUTOR_GATEWAY_SERVICE_API_KEY",
    kind: Kind::String,
    default: None,
    required: false,
    secret: true,
    edition: Edition::Both,
    description: "The platform service key: the value the Control Plane holds under the same \
                  name and registers at a start. The gateway presents it to the \
                  Control Plane when it forwards a partner's finding from the mTLS listener. \
                  Required when BRUTOR_CONTROL_PLANE_INTERNAL_URL is set; never logged.",
    example: "<the service API key of the installation>",
    accepted: "at least 32 characters, not a placeholder from an example file",
};

/// The Community gateway's variables.
pub static REGISTRY: Registry = Registry {
    service: "core",
    title: "Brutor Agent Control, Core Gateway (Community Edition)",
    vars: &[
        &DATABASE_URL,
        &REDIS_URL,
        &BRUTOR_REDIS_MAXMEMORY_POLICY,
        &BRUTOR_LIMITS_WITHOUT_REDIS,
        &BRUTOR_EXTRA_CA_FILE,
        &ENCRYPTION_KEY,
        &BRUTOR_KEYRING_RELOAD_SECS,
        &BRUTOR_KEYRING_REENCRYPT_SECS,
        &BRUTOR_KEYRING_BACKEND,
        &BRUTOR_KEYRING_REQUIRE_HSM_ENABLED,
        &BRUTOR_KEYRING_BACKEND_HEALTH_SECS,
        &BRUTOR_KEYRING_AWS_KMS_KEY_ID,
        &BRUTOR_KEYRING_AWS_KMS_REGION,
        &BRUTOR_KEYRING_AWS_KMS_ENDPOINT,
        &BRUTOR_KEYRING_AWS_KMS_PREVIOUS_KEYS,
        &BRUTOR_KEYRING_GCP_KMS_KEY,
        &BRUTOR_KEYRING_GCP_KMS_ENDPOINT,
        &BRUTOR_KEYRING_GCP_CREDENTIALS_FILE,
        &BRUTOR_KEYRING_GCP_KMS_PREVIOUS_KEYS,
        &BRUTOR_KEYRING_AZURE_KEY_ID,
        &BRUTOR_KEYRING_AZURE_TENANT_ID,
        &BRUTOR_KEYRING_AZURE_CLIENT_ID,
        &BRUTOR_KEYRING_AZURE_CLIENT_SECRET,
        &BRUTOR_KEYRING_AZURE_CLIENT_CERTIFICATE_FILE,
        &BRUTOR_KEYRING_AZURE_FEDERATED_TOKEN_FILE,
        &BRUTOR_KEYRING_AZURE_AUTHORITY_HOST,
        &BRUTOR_KEYRING_AZURE_PREVIOUS_KEYS,
        &BRUTOR_KEYRING_VAULT_ADDR,
        &BRUTOR_KEYRING_VAULT_NAMESPACE,
        &BRUTOR_KEYRING_VAULT_TRANSIT_MOUNT,
        &BRUTOR_KEYRING_VAULT_TRANSIT_KEY,
        &BRUTOR_KEYRING_VAULT_TOKEN,
        &BRUTOR_KEYRING_VAULT_TOKEN_FILE,
        &BRUTOR_KEYRING_VAULT_APPROLE_ROLE_ID,
        &BRUTOR_KEYRING_VAULT_APPROLE_SECRET_ID_FILE,
        &BRUTOR_KEYRING_VAULT_KUBERNETES_ROLE,
        &BRUTOR_KEYRING_VAULT_KUBERNETES_TOKEN_FILE,
        &BRUTOR_KEYRING_VAULT_AUTH_MOUNT,
        &BRUTOR_KEYRING_VAULT_PREVIOUS_KEYS,
        &BRUTOR_KEYRING_PKCS11_MODULE,
        &BRUTOR_KEYRING_PKCS11_KEY,
        &BRUTOR_KEYRING_PKCS11_PIN,
        &BRUTOR_KEYRING_PKCS11_PIN_FILE,
        &BRUTOR_KEYRING_PKCS11_PREVIOUS_KEYS,
        &BRUTOR_GATEWAY_LISTEN_ADDR,
        &BRUTOR_GATEWAY_STOP_GRACE_SECS,
        &BRUTOR_GATEWAY_PUBLIC_URL,
        &BRUTOR_CORS_ORIGINS,
        &BRUTOR_TRUSTED_PROXIES,
        &BRUTOR_TRUSTED_PROXIES_STRICT_ENABLED,
        &BRUTOR_GATEWAY_MTLS_LISTEN_ADDR,
        &BRUTOR_GATEWAY_MTLS_CERT_FILE,
        &BRUTOR_GATEWAY_MTLS_KEY_FILE,
        &BRUTOR_GATEWAY_MTLS_PUBLIC_URL,
        &BRUTOR_GATEWAY_MTLS_HANDSHAKE_TIMEOUT_MS,
        &BRUTOR_GATEWAY_MTLS_MAX_HANDSHAKES_IN_FLIGHT,
        &BRUTOR_GATEWAY_MTLS_MAX_CONNECTIONS,
        &BRUTOR_GATEWAY_MTLS_MAX_CHAIN_CERTIFICATES,
        &BRUTOR_GATEWAY_MTLS_MAX_CERTIFICATE_BYTES,
        &BRUTOR_GATEWAY_MTLS_MAX_CHAIN_BYTES,
        &BRUTOR_GATEWAY_PROXY_LISTEN_ADDR,
        &BRUTOR_GATEWAY_PROXY_CERT_FILE,
        &BRUTOR_GATEWAY_PROXY_KEY_FILE,
        &BRUTOR_GATEWAY_PROXY_CLIENT_CA_FILE,
        &BRUTOR_GATEWAY_PROXY_CLIENT_IDS_FILE,
        &BRUTOR_FORWARDED_CLIENT_CERT,
        &BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_URL,
        &BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_CERT_FILE,
        &BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_KEY_FILE,
        &BRUTOR_AWS_STS_PARTITIONS,
        &BRUTOR_AWS_STS_FIPS_ENABLED,
        &BRUTOR_AWS_STS_MAX_IN_FLIGHT,
        &BRUTOR_AWS_STS_MAX_QUEUED,
        &BRUTOR_AWS_STS_QUEUE_TIMEOUT_MS,
        &BRUTOR_AZURE_AMBIENT_IDENTITY_TENANTS,
        &AZURE_FEDERATED_TOKEN_FILE,
        &AZURE_CLIENT_ID,
        &AZURE_TENANT_ID,
        &AZURE_AUTHORITY_HOST,
        &IDENTITY_ENDPOINT,
        &IDENTITY_HEADER,
        &JWT_EXPIRES_IN_SECS,
        &BRUTOR_OAUTH_REFRESH_TOKEN_LIFETIME_SECS,
        &BRUTOR_GATEWAY_DB_POOL_SIZE,
        &BRUTOR_TOOL_PRICE_CEILING_USD,
        &BRUTOR_MCP_TIMEOUT_SECS,
        &BRUTOR_A2A_DELEGATION_MAX_AGE_SECS,
        &BRUTOR_EMBEDDING_MODEL,
        &BRUTOR_JUDGE_MODEL,
        &BRUTOR_MEDIA_STORAGE_BACKEND,
        &BRUTOR_MEDIA_BUCKET,
        &BRUTOR_MEDIA_S3_REGION,
        &AWS_REGION,
        &BRUTOR_MEDIA_S3_ENDPOINT,
        &BRUTOR_MEDIA_S3_PUBLIC_ENDPOINT,
        &BRUTOR_MEDIA_S3_FORCE_PATH_STYLE_ENABLED,
        &BRUTOR_MEDIA_S3_ACCESS_KEY_ID,
        &BRUTOR_MEDIA_S3_SECRET_ACCESS_KEY,
        &BRUTOR_MEDIA_SIGNED_URL_TTL_SECS,
        &BRUTOR_MEDIA_FILESYSTEM_DIR,
        &BRUTOR_MEDIA_FILESYSTEM_MAX_BYTES,
        &BRUTOR_SKILL_RUNNER_URL,
        &BRUTOR_SKILL_RUNNER_JWT_SECRET,
        &BRUTOR_SKILL_RUNNER_SANDBOX_TIMEOUT_SECS,
        &BRUTOR_SKILL_RUNNER_TRUSTED_TIMEOUT_SECS,
        &BRUTOR_OUTBOUND_ALLOW_HOSTS,
        &BRUTOR_OUTBOUND_LIST_LIMITS,
        &BRUTOR_OUTBOUND_OWN_SERVICES,
        &BRUTOR_OUTBOUND_PROXY,
        &BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE,
        &BRUTOR_OUTBOUND_NO_PROXY,
        &HTTP_PROXY,
        &HTTPS_PROXY,
        &ALL_PROXY,
        &NO_PROXY,
        &HTTP_PROXY_LOWER,
        &HTTPS_PROXY_LOWER,
        &ALL_PROXY_LOWER,
        &NO_PROXY_LOWER,
        &BRUTOR_A2A_DEMO_HANDLERS_ENABLED,
        &BRUTOR_AUTONOMY_FALLBACK_FLOOR,
        &BRUTOR_AUDIT_SIGNING_KEY,
        &BRUTOR_AUDIT_SIGNING_KEY_REF,
        &BRUTOR_REQUIRE_SIGNED_EVIDENCE_ENABLED,
        &BRUTOR_AUDIT_TRUSTED_KEYS,
        &BRUTOR_AUDIT_LOSS_POLICY,
        &BRUTOR_AUDIT_WAL_DIR,
        &BRUTOR_AUDIT_WAL_MAX_BYTES,
        &BRUTOR_AUDIT_ADMISSION_WAIT_MS,
        &BRUTOR_SPOOL_MAX_ITEMS,
        &BRUTOR_USAGE_DEAD_LETTER_TTL_SECS,
        &BRUTOR_EVIDENCE_SIGNING_KEY,
        &BRUTOR_EVIDENCE_SIGNING_KEY_REF,
        &BRUTOR_EVIDENCE_TENANT_KEY_CUSTODY,
        &BRUTOR_EVIDENCE_RETIRED_KEYS,
        &BRUTOR_DEPLOYMENT_ID,
        &BRUTOR_EVIDENCE_ISSUER,
        &BRUTOR_EVIDENCE_HEAD_CADENCE_ENTRIES,
        &BRUTOR_EVIDENCE_HEAD_CADENCE_SECS,
        &BRUTOR_EVIDENCE_WITNESS_ENABLED,
        &BRUTOR_EVIDENCE_PROFILE_AAC_ENABLED,
        &BRUTOR_METRICS_ENABLED,
        &BRUTOR_METRICS_LISTEN_ADDR,
        &OTEL_EXPORTER_OTLP_ENDPOINT,
        &OTEL_SERVICE_NAME,
        &BRUTOR_CLOUD_IP_RANGES_DIR,
        &BRUTOR_IP_INTEL_MMDB_PATH,
        &BRUTOR_CONTROL_PLANE_INTERNAL_URL,
        &BRUTOR_GATEWAY_SERVICE_API_KEY,
        &BRUTOR_LOG_JSON_ENABLED,
        &RUST_LOG,
    ],
};

/// The prefix of the product's own variables.
pub const PRODUCT_PREFIX: &str = "BRUTOR_";

// ── the registry of a distribution ─────────────────────────────────────────

/// `base` and the variables `vars`: the registry of a composition that
/// reads more than `base` does.
///
/// The result lives for the rest of the process: call it once per
/// composition and keep it.
pub fn extend(
    base: &'static Registry,
    title: &'static str,
    vars: &[&'static EnvVar],
) -> &'static Registry {
    let mut all_vars: Vec<&'static EnvVar> = base.vars.to_vec();
    for var in vars {
        if !all_vars.iter().any(|known| known.name == var.name) {
            all_vars.push(var);
        }
    }
    Box::leak(Box::new(Registry {
        service: base.service,
        title,
        vars: Box::leak(all_vars.into_boxed_slice()),
    }))
}

/// The registry of a distribution: the Community variables and those its
/// extensions declare (`Extension::env_vars`). Without an extension that
/// declares one it is [`REGISTRY`] itself.
pub fn assemble(
    title: &'static str,
    extensions: &[&dyn crate::builder::Extension],
) -> &'static Registry {
    let vars: Vec<&'static EnvVar> = extensions
        .iter()
        .flat_map(|extension| extension.env_vars().iter().copied())
        .collect();
    if vars.is_empty() {
        return &REGISTRY;
    }
    extend(&REGISTRY, title, &vars)
}

// ── the process environment ────────────────────────────────────────────────

/// The environment of this process, and the registry it was read through.
static PROCESS: RwLock<Option<(&'static Registry, Arc<Env>)>> = RwLock::new(None);

fn installed() -> Option<(&'static Registry, Arc<Env>)> {
    PROCESS
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

fn install(registry: &'static Registry, env: Env) -> Arc<Env> {
    let env = Arc::new(env);
    *PROCESS.write().unwrap_or_else(PoisonError::into_inner) = Some((registry, Arc::clone(&env)));
    env
}

/// Read the process environment through `registry` where no start did.
///
/// # Panics
/// When the environment is refused. The message is the refusal.
fn read_unstarted(registry: &'static Registry) -> (&'static Registry, Arc<Env>) {
    let env = Env::from_process(registry)
        .and_then(|env| crate::config::check(&env).map(|()| env))
        .unwrap_or_else(|refusal| panic!("{refusal}"));
    (registry, install(registry, env))
}

/// The environment of this process.
///
/// A binary reads it first thing ([`load`], through the builder) and stops
/// on a refusal. Where nothing did (a test that composes the gateway in its
/// own process) it is read at the first call, through [`REGISTRY`], under
/// the same rules.
///
/// # Panics
/// When nothing loaded it and the environment is refused: a value is
/// malformed. The message is the refusal.
pub fn process() -> Arc<Env> {
    installed().unwrap_or_else(|| read_unstarted(&REGISTRY)).1
}

/// [`process`] for an extension, which reads variables of its own: `vars`
/// (what its `Extension::env_vars` declares).
///
/// In a gateway the builder started, the environment was read through the
/// composition's registry, which holds them. Where nothing started (a test
/// that composes extensions in its own process), the registry the
/// environment is read through grows by them, under the same rules.
///
/// # Panics
/// As [`process`].
pub fn process_with(vars: &'static [&'static EnvVar]) -> Arc<Env> {
    let (registry, env) = installed().unwrap_or_else(|| read_unstarted(&REGISTRY));
    if vars.iter().all(|var| registry.find(var.name).is_some()) {
        return env;
    }
    read_unstarted(extend(registry, registry.title, vars)).1
}

/// Read the process environment for a start, through `registry` (the
/// composition's: [`assemble`]): a malformed
/// value and a missing required variable are each refused, every one found,
/// one line per name and never a value. On success the result is what
/// [`process`] returns from then on. `config::load` is what a binary calls,
/// through the builder: it also refuses a value that is out of range.
pub fn load(registry: &'static Registry) -> Result<Arc<Env>, EnvError> {
    // The process's names that are retired (unregistered; names only).
    refuse_retired(
        RETIRED
            .iter()
            .flat_map(|(name, _)| registry.unregistered_in_process(name))
            .filter(|found| RETIRED.iter().any(|(retired, _)| retired == found)),
    )?;
    Ok(install(registry, Env::load(registry)?))
}

/// Names the gateway no longer reads, with what replaced them. A start with
/// one of them set is refused (one line per name, never a value): there are
/// no aliases.
pub const RETIRED: &[(&str, &str)] = &[
    (
        "JWT_SECRET",
        "unset: the gateway holds no secret shared with the Control Plane; session tokens are \
         verified with the session issuers' public keys (issuer_signing_keys), and the gateway's \
         own MCP access and refresh tokens are signed with the tenants' token signing keys",
    ),
    (
        "JWT_ALGORITHM",
        "unset: session tokens are ES256, named by their key; the gateway's own MCP access \
         and refresh tokens are ES256 under the tenant's token signing keys",
    ),
];

/// Refuse every retired name among `names`.
pub fn refuse_retired(names: impl IntoIterator<Item = String>) -> Result<(), EnvError> {
    let mut problems: Vec<Problem> = Vec::new();
    for name in names {
        if let Some((retired, instead)) = RETIRED.iter().find(|(r, _)| *r == name) {
            problems.push(Problem::Invalid {
                name: retired,
                expected: (*instead).to_string(),
            });
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(EnvError(problems))
    }
}

/// [`load`] for a tool that needs only some of the Community gateway's
/// variables: a missing required variable is refused by the accessor that
/// needs it.
pub fn load_partial() -> Result<Arc<Env>, EnvError> {
    let env = Env::from_process(&REGISTRY)?;
    crate::config::check(&env)?;
    Ok(install(&REGISTRY, env))
}

/// Read the process environment again. For a test that changed it: the
/// gateway reads its environment once.
#[cfg(any(test, feature = "db-tests"))]
pub fn reload_for_tests() {
    let registry = installed().map_or(&REGISTRY, |(registry, _)| registry);
    let _ = read_unstarted(registry);
}

// ── reading ────────────────────────────────────────────────────────────────

/// A refusal of `var`: what it must be, never what it was.
pub fn invalid(var: &'static EnvVar, expected: impl Into<String>) -> EnvError {
    EnvError(vec![Problem::Invalid {
        name: var.name,
        expected: expected.into(),
    }])
}

/// A number of `var`'s type that is 1 or more.
pub fn positive<T>(env: &Env, var: &'static EnvVar) -> Result<T, EnvError>
where
    T: FromStr + PartialOrd + Default,
{
    let value: T = env.number(var)?;
    if value > T::default() {
        Ok(value)
    } else {
        Err(invalid(var, format!("{} (it is 0)", var.accepted)))
    }
}

/// [`positive`] and at most `max`.
pub fn positive_at_most<T>(env: &Env, var: &'static EnvVar, max: T) -> Result<T, EnvError>
where
    T: FromStr + PartialOrd + Default,
{
    let value: T = positive(env, var)?;
    if value <= max {
        Ok(value)
    } else {
        Err(invalid(var, var.accepted.to_string()))
    }
}

/// An Ed25519 key or seed: 32 bytes written as 64 hexadecimal characters.
pub fn hex_32(raw: &str) -> Option<[u8; 32]> {
    let raw = raw.trim();
    if raw.len() != 64 {
        return None;
    }
    hex::decode(raw).ok()?.try_into().ok()
}

/// Every problem of `results`, as one refusal.
pub fn all_of(results: impl IntoIterator<Item = Result<(), EnvError>>) -> Result<(), EnvError> {
    let problems: Vec<Problem> = results
        .into_iter()
        .filter_map(Result::err)
        .flat_map(|refusal| refusal.0)
        .collect();
    if problems.is_empty() {
        Ok(())
    } else {
        Err(EnvError(problems))
    }
}

// ── variables this gateway does not read ───────────────────────────────────

/// Whether `name` is one a container platform sets for every service of a
/// namespace (Kubernetes service links, Docker links): `<SERVICE>_PORT`,
/// `<SERVICE>_SERVICE_HOST`, `<SERVICE>_PORT_8100_TCP_ADDR` and the like. A
/// service called `brutor-…` gives every pod such `BRUTOR_…` variables.
pub fn is_service_link(name: &str) -> bool {
    if name.ends_with("_SERVICE_HOST") || name.ends_with("_SERVICE_PORT") || name.ends_with("_PORT")
    {
        return true;
    }
    if name.contains("_SERVICE_PORT_") {
        return true;
    }
    // `_PORT_<number>_<TCP|UDP|SCTP>[_PROTO|_PORT|_ADDR]`
    name.match_indices("_PORT_").any(|(at, _)| {
        let rest = &name[at + "_PORT_".len()..];
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        digits > 0
            && ["_TCP", "_UDP", "_SCTP"].iter().any(|protocol| {
                rest[digits..]
                    .strip_prefix(protocol)
                    .is_some_and(|tail| matches!(tail, "" | "_PROTO" | "_PORT" | "_ADDR"))
            })
    })
}

/// The product's variables (`BRUTOR_*`) that are set in this process and
/// that `registry` does not know: a misspelt name, a variable of another
/// service, or one of an edition this binary is not. Service links are left
/// out ([`is_service_link`]).
pub fn unread_product_variables(registry: &Registry) -> Vec<String> {
    registry
        .unregistered_in_process(PRODUCT_PREFIX)
        .into_iter()
        .filter(|name| !is_service_link(name))
        .collect()
}

/// Say, once at start, which product variables are set and not read. They
/// are not refused: a container platform may set `BRUTOR_*` names of its
/// own, and no list of them is complete.
pub fn warn_of_unread_product_variables(registry: &Registry, edition: &str) {
    let unread = unread_product_variables(registry);
    if !unread.is_empty() {
        tracing::warn!(
            variables = %unread.join(", "),
            "these BRUTOR_* variables are set and this gateway ({edition}) does not read them: \
             a misspelt name, a variable of another service or of another edition. They have \
             no effect here"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_links_are_recognised_and_settings_are_not() {
        for link in [
            "BRUTOR_GATEWAY_CORE_SERVICE_HOST",
            "BRUTOR_GATEWAY_CORE_SERVICE_PORT",
            "BRUTOR_GATEWAY_CORE_SERVICE_PORT_HTTP",
            "BRUTOR_GATEWAY_CORE_PORT",
            "BRUTOR_GATEWAY_CORE_PORT_8100_TCP",
            "BRUTOR_GATEWAY_CORE_PORT_8100_TCP_PROTO",
            "BRUTOR_GATEWAY_CORE_PORT_8100_TCP_PORT",
            "BRUTOR_GATEWAY_CORE_PORT_8100_TCP_ADDR",
        ] {
            assert!(is_service_link(link), "{link}");
        }
        for setting in [
            "BRUTOR_GATEWAY_LISTEN_ADDR",
            "BRUTOR_OUTBOUND_DENY_PRIVATE_ENABLE",
            "BRUTOR_PORT_FORWARDING",
            "BRUTOR_X_PORT_TCP_ADDR",
        ] {
            assert!(!is_service_link(setting), "{setting}");
        }
    }

    #[test]
    fn a_number_that_must_be_positive_refuses_zero_without_printing_it() {
        let env = Env::from_pairs(&REGISTRY, [("BRUTOR_GATEWAY_DB_POOL_SIZE", "0")]).unwrap();
        let refusal = positive::<u32>(&env, &BRUTOR_GATEWAY_DB_POOL_SIZE)
            .unwrap_err()
            .to_string();
        assert!(
            refusal.contains("BRUTOR_GATEWAY_DB_POOL_SIZE is not valid"),
            "{refusal}"
        );
        let env = Env::from_pairs(&REGISTRY, [("BRUTOR_GATEWAY_DB_POOL_SIZE", "7")]).unwrap();
        assert_eq!(positive::<u32>(&env, &BRUTOR_GATEWAY_DB_POOL_SIZE), Ok(7));
    }

    #[test]
    fn a_key_is_64_hexadecimal_characters() {
        assert!(hex_32(&"ab".repeat(32)).is_some());
        assert!(hex_32(&format!(" {} ", "ab".repeat(32))).is_some());
        assert!(hex_32(&"ab".repeat(31)).is_none());
        assert!(hex_32(&"zz".repeat(32)).is_none());
        assert!(hex_32("").is_none());
    }
}
